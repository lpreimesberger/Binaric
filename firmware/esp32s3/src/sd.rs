//! microSD over the ESP32-S3 SDMMC host (4-bit, default speed), as an `embedded-sdmmc`
//! `BlockDevice`. esp-hal provides the raw host (commands, block DMA); this is the SD card
//! bring-up on top of it (SD Physical Layer Simplified Spec v9, section 4.2) and single-block
//! reads and writes through a DMA-safe bounce buffer.

use core::cell::RefCell;

use embedded_sdmmc::{Block, BlockCount, BlockDevice, BlockIdx, TimeSource, Timestamp};
use esp_hal::{
    Blocking,
    delay::Delay,
    dma::aligned::InternalMemory,
    sdmmc::{BlockingError, BusWidth, CommandFlags, ResponseLen, Slot},
};

/// Default-speed clock after identification (the spec allows 25 MHz).
const DATA_HZ: u32 = 20_000_000;
const IDENT_HZ: u32 = 400_000;

#[derive(Debug)]
#[allow(
    dead_code,
    reason = "the payload is read through Debug, in the boot log"
)]
pub enum SdError {
    /// The host reported an error (timeouts here usually mean no card).
    Bus(BlockingError),
    /// The card never finished power-up (ACMD41).
    NotReady,
    /// The card answered CMD8 with the wrong pattern, or has an unknown CSD layout.
    Unsupported,
    /// The card did not return to the transfer state after a write.
    Stuck,
}

impl core::fmt::Display for SdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for SdError {}

impl From<BlockingError> for SdError {
    fn from(e: BlockingError) -> Self {
        Self::Bus(e)
    }
}

pub struct SdCard<'d> {
    slot: RefCell<Slot<'d, 0, Blocking>>,
    /// DMA bounce buffer: `Block`s are not guaranteed to be DMA-aligned.
    buf: RefCell<InternalMemory<[u8; 512]>>,
    rca_arg: u32,
    /// SDHC/SDXC cards are block-addressed; SDSC cards are byte-addressed.
    block_addressed: bool,
    blocks: u32,
}

fn cmd(
    slot: &mut Slot<'_, 0, Blocking>,
    index: u8,
    arg: u32,
    len: ResponseLen,
    crc: bool,
    busy: bool,
) -> Result<[u32; 4], SdError> {
    let flags = CommandFlags {
        wait_complete: true,
        stop_abort: false,
        busy,
    };
    Ok(slot.command_blocking(index, arg, len, crc, flags)?)
}

impl<'d> SdCard<'d> {
    /// Identifies and selects the card, switches to 4-bit at 20 MHz.
    #[allow(
        clippy::large_stack_frames,
        reason = "runs once at boot; the card (with its 512 B DMA buffer) moves into main's frame"
    )]
    pub fn init(mut slot: Slot<'d, 0, Blocking>, delay: &Delay) -> Result<Self, SdError> {
        slot.set_bus_low_level(BusWidth::Bit1, IDENT_HZ)
            .map_err(|e| SdError::Bus(BlockingError::Op(e)))?;
        slot.send_init_sequence()?;
        cmd(&mut slot, 0, 0, ResponseLen::None, false, false)?; // GO_IDLE_STATE
        delay.delay_millis(2);
        // SEND_IF_COND: 2.7-3.6 V, check pattern 0xAA. No answer = a v1 (SDSC) card.
        let v2 = match cmd(&mut slot, 8, 0x1AA, ResponseLen::Short, true, false) {
            Ok(r) if r[0] & 0xFFF == 0x1AA => true,
            Ok(_) => return Err(SdError::Unsupported),
            Err(_) => false,
        };
        // ACMD41 until the card leaves the busy state (bit 31), asking for high capacity.
        let hcs = if v2 { 1 << 30 } else { 0 };
        let mut ocr = 0;
        for _ in 0..100 {
            cmd(&mut slot, 55, 0, ResponseLen::Short, true, false)?;
            ocr = cmd(
                &mut slot,
                41,
                hcs | 0x00FF_8000,
                ResponseLen::Short,
                false,
                false,
            )?[0];
            if ocr & (1 << 31) != 0 {
                break;
            }
            delay.delay_millis(10);
        }
        if ocr & (1 << 31) == 0 {
            return Err(SdError::NotReady);
        }
        let block_addressed = ocr & (1 << 30) != 0;
        cmd(&mut slot, 2, 0, ResponseLen::Long, true, false)?; // ALL_SEND_CID
        let rca_arg = cmd(&mut slot, 3, 0, ResponseLen::Short, true, false)?[0] & 0xFFFF_0000; // SEND_RELATIVE_ADDR
        let csd = cmd(&mut slot, 9, rca_arg, ResponseLen::Long, true, false)?; // SEND_CSD
        let blocks = csd_blocks(&csd).ok_or(SdError::Unsupported)?;
        cmd(&mut slot, 7, rca_arg, ResponseLen::Short, true, true)?; // SELECT_CARD (R1b)
        cmd(&mut slot, 55, rca_arg, ResponseLen::Short, true, false)?;
        cmd(&mut slot, 6, 2, ResponseLen::Short, true, false)?; // SET_BUS_WIDTH: 4-bit
        slot.set_bus_low_level(BusWidth::Bit4, DATA_HZ)
            .map_err(|e| SdError::Bus(BlockingError::Op(e)))?;
        cmd(&mut slot, 16, 512, ResponseLen::Short, true, false)?; // SET_BLOCKLEN
        Ok(Self {
            slot: RefCell::new(slot),
            buf: RefCell::new(InternalMemory::new([0; 512])),
            rca_arg,
            block_addressed,
            blocks,
        })
    }

    pub fn megabytes(&self) -> u32 {
        self.blocks / 2048
    }

    pub fn high_capacity(&self) -> bool {
        self.block_addressed
    }

    fn addr(&self, idx: u32) -> u32 {
        if self.block_addressed { idx } else { idx * 512 }
    }

    /// Polls SEND_STATUS until the card is back in `tran` with READY_FOR_DATA. While a card
    /// programs a block it may not answer at all, so a timed-out poll means "still busy".
    fn wait_ready(&self, slot: &mut Slot<'_, 0, Blocking>) -> Result<(), SdError> {
        for _ in 0..50_000 {
            let Ok(r) = cmd(slot, 13, self.rca_arg, ResponseLen::Short, true, false) else {
                continue;
            };
            if r[0] & (1 << 8) != 0 && (r[0] >> 9) & 0xF == 4 {
                return Ok(());
            }
        }
        Err(SdError::Stuck)
    }
}

/// Card capacity in 512-byte blocks from the CSD (resp[0] = bits 31..0 of the 128-bit CSD).
fn csd_blocks(r: &[u32; 4]) -> Option<u32> {
    let bits = |lo: u32, n: u32| -> u32 {
        let v = (u128::from(r[3]) << 96)
            | (u128::from(r[2]) << 64)
            | (u128::from(r[1]) << 32)
            | u128::from(r[0]);
        ((v >> lo) & ((1u128 << n) - 1)) as u32
    };
    match bits(126, 2) {
        // CSD v2 (SDHC/SDXC): (C_SIZE + 1) * 512 KiB.
        1 => Some((bits(48, 22) + 1).saturating_mul(1024)),
        // CSD v1 (SDSC): (C_SIZE + 1) * 2^(C_SIZE_MULT + 2) * 2^READ_BL_LEN bytes.
        0 => {
            let bytes = u64::from(bits(62, 12) + 1) << (bits(47, 3) + 2 + bits(80, 4));
            Some((bytes / 512) as u32)
        }
        _ => None,
    }
}

impl BlockDevice for SdCard<'_> {
    type Error = SdError;

    fn read(&self, blocks: &mut [Block], start: BlockIdx) -> Result<(), SdError> {
        let mut slot = self.slot.borrow_mut();
        let mut buf = self.buf.borrow_mut();
        for (i, block) in blocks.iter_mut().enumerate() {
            let addr = self.addr(start.0 + i as u32);
            slot.read_blocks_blocking(17, addr, buf.get_mut().unsize(), 512, 1)?; // READ_SINGLE_BLOCK
            block.contents.copy_from_slice(&*buf.get_mut());
        }
        Ok(())
    }

    fn write(&self, blocks: &[Block], start: BlockIdx) -> Result<(), SdError> {
        let mut slot = self.slot.borrow_mut();
        let mut buf = self.buf.borrow_mut();
        for (i, block) in blocks.iter().enumerate() {
            let addr = self.addr(start.0 + i as u32);
            buf.get_mut().copy_from_slice(&block.contents);
            // WRITE_BLOCK, retried: a card still busy with the previous block can miss it.
            let mut tries = 0;
            loop {
                self.wait_ready(&mut slot)?;
                match slot.write_blocks_blocking(24, addr, buf.get_mut().unsize(), 512, 1) {
                    Ok(_) => break,
                    Err(e) if tries >= 3 => return Err(e.into()),
                    Err(_) => tries += 1,
                }
            }
            self.wait_ready(&mut slot)?;
        }
        Ok(())
    }

    fn num_blocks(&self) -> Result<BlockCount, SdError> {
        Ok(BlockCount(self.blocks))
    }
}

/// No RTC on this board: files get a fixed timestamp.
pub struct FixedClock;

impl TimeSource for FixedClock {
    fn get_timestamp(&self) -> Timestamp {
        Timestamp {
            year_since_1970: 56,
            zero_indexed_month: 11,
            zero_indexed_day: 10,
            hours: 12,
            minutes: 0,
            seconds: 0,
        }
    }
}
