#![no_std]
#![no_main]

use binaric_embed::{
    vm_exec, EmbedHost, HostArg, HostResult, OtaSlotManager, SliceResolver, VmScratch, XipImage,
};

const ALLOWED_MASK: u64 = 0x1F;
use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.init, "ax"
    .global _start
_start:
    la sp, __stack_top
    call rust_main
1:
    j 1b
"#
);

struct StaticCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for StaticCell<T> {}

static SCRATCH: StaticCell<VmScratch<128, 512>> = StaticCell(UnsafeCell::new(VmScratch::new()));
static OTA_MGR: StaticCell<OtaSlotManager<1024>> =
    StaticCell(UnsafeCell::new(OtaSlotManager::new(ALLOWED_MASK)));

struct ProbeHost;

impl EmbedHost for ProbeHost {
    fn stdout_write(&mut self, msg: &str) {
        unsafe {
            for &b in msg.as_bytes() {
                core::ptr::write_volatile(0x1000_0000 as *mut u8, b);
            }
        }
    }

    fn kv_get(&mut self, _key: &str) -> i64 {
        unsafe { core::ptr::read_volatile(0x1000_0008 as *const i64) }
    }

    fn kv_put(&mut self, _key: &str, val: i64) {
        unsafe {
            core::ptr::write_volatile(0x1000_0008 as *mut i64, val);
        }
    }

    fn clock_now_ms(&mut self) -> i64 {
        unsafe { core::ptr::read_volatile(0x0200_BFF8 as *const u32) as i64 }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe {
            core::arch::asm!("wfi");
        }
    }
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    let scratch = unsafe { &mut *SCRATCH.0.get() };
    let mgr = unsafe { &mut *OTA_MGR.0.get() };
    let mut host = ProbeHost;

    // Reference an external volatile buffer so LTO retains full XipImage + vm_exec + OtaSlotManager
    let mmio_buf = unsafe { core::slice::from_raw_parts(0x8020_0000 as *const u8, 512) };
    if mgr.install_initial(mmio_buf).is_ok() {
        let _ = mgr.apply_ota(mmio_buf);
        if let Ok(img) = XipImage::validate(mmio_buf, ALLOWED_MASK) {
            let arg = unsafe { core::ptr::read_volatile(0x1000_0010 as *const i64) };
            let callees = [img];
            let resolver = SliceResolver(&callees);
            let _ = vm_exec(&img, &[HostArg::I64(arg)], &mut host, &resolver, scratch, 1000);
            let _ = mgr.exec_frame_with_midframe_ota(
                &[HostArg::Cap(binaric_embed::ResourceId::Kv)],
                &mut host,
                &resolver,
                scratch,
                1000,
                Some(mmio_buf),
            );
        }
    }
    if let Ok(img) = mgr.active_image() {
        let callees = [img];
        let resolver = SliceResolver(&callees);
        let _ = vm_exec(&img, &[], &mut host, &resolver, scratch, 100).map(|o| {
            if let Some(HostResult::I64(v)) = o.as_slice().first() {
                unsafe { core::ptr::write_volatile(0x1000_0018 as *mut i64, *v) };
            }
        });
    }
    loop {
        unsafe {
            core::arch::asm!("wfi");
        }
    }
}
