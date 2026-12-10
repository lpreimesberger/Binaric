#include <stdint.h>
#include <stddef.h>

#define UART0_TX       ((volatile uint8_t *)0x10000000u)
#define SIFIVE_TEST    ((volatile uint32_t *)0x00100000u)
#define CLINT_MTIME_LO ((volatile uint32_t *)0x0200BFF8u)
#define CLINT_MTIME_HI ((volatile uint32_t *)0x0200BFFCu)

#define FINISHER_PASS  0x5555u
#define FINISHER_FAIL  ((1u << 16) | 0x3333u)

extern uint32_t __stack_bottom;
extern uint32_t __stack_top;

static inline void uart_putc(uint8_t c) {
    *UART0_TX = c;
}

static void uart_puts(const char *s) {
    while (*s) {
        uart_putc((uint8_t)*s++);
    }
}

static void uart_u64(uint64_t v) {
    char buf[24];
    size_t idx = sizeof(buf);
    if (v == 0) {
        uart_putc('0');
        return;
    }
    while (v > 0) {
        buf[--idx] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (idx < sizeof(buf)) {
        uart_putc((uint8_t)buf[idx++]);
    }
}

__attribute__((noinline)) static uint64_t read_mtime(void) {
    for (;;) {
        uint32_t hi1 = *CLINT_MTIME_HI;
        uint32_t lo  = *CLINT_MTIME_LO;
        uint32_t hi2 = *CLINT_MTIME_HI;
        if (hi1 == hi2) {
            return ((uint64_t)hi1 << 32) | (uint64_t)lo;
        }
    }
}

__attribute__((noinline)) static uint64_t read_minstret(void) {
    for (;;) {
        uint32_t hi1, lo, hi2;
        __asm__ volatile("csrr %0, minstreth" : "=r"(hi1));
        __asm__ volatile("csrr %0, minstret"  : "=r"(lo));
        __asm__ volatile("csrr %0, minstreth" : "=r"(hi2));
        if (hi1 == hi2) {
            return ((uint64_t)hi1 << 32) | (uint64_t)lo;
        }
    }
}

__attribute__((noreturn)) static void qemu_exit(int ok) {
    *SIFIVE_TEST = ok ? FINISHER_PASS : FINISHER_FAIL;
    for (;;) {
        __asm__ volatile("wfi");
    }
}

__attribute__((noreturn)) static void fail(const char *msg) {
    uart_puts("FAIL: ");
    uart_puts(msg);
    uart_puts("\n");
    qemu_exit(0);
}

static int c_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

typedef struct {
    const char *key;
    int64_t val;
} KvSlot;

typedef struct {
    KvSlot kv[8];
    size_t kv_len;
    uint32_t logs;
    int echo_uart;
} McuHost;

static int64_t host_kv_get(const McuHost *h, const char *key) {
    for (size_t i = 0; i < h->kv_len; i++) {
        if (c_streq(h->kv[i].key, key)) {
            return h->kv[i].val;
        }
    }
    return 0;
}

static void host_kv_put(McuHost *h, const char *key, int64_t val) {
    for (size_t i = 0; i < h->kv_len; i++) {
        if (c_streq(h->kv[i].key, key)) {
            h->kv[i].val = val;
            return;
        }
    }
    if (h->kv_len < 8) {
        h->kv[h->kv_len].key = key;
        h->kv[h->kv_len].val = val;
        h->kv_len++;
    }
}

static void host_stdout_write(McuHost *h, const char *msg) {
    h->logs++;
    if (h->echo_uart) {
        uart_puts("[MCU] ");
        uart_puts(msg);
        uart_puts("\n");
    }
}

static int64_t host_clock_now_ms(void) {
    return (int64_t)(read_mtime() / 10000ULL);
}

__attribute__((noinline)) static int64_t compute_duty_v2(int64_t temp, int64_t setpoint) {
    if (temp < setpoint + 2) {
        return 0;
    }
    if (!(temp < 80)) {
        return 100;
    }
    int64_t raw = (temp - setpoint) * 12;
    return (raw < 100) ? raw : 100;
}

__attribute__((noinline)) static int64_t control_tick_v2(McuHost *h) {
    int64_t temp = host_kv_get(h, "adc_temp");
    int64_t sp = host_kv_get(h, "cfg_setpoint");
    int64_t prev_peak = host_kv_get(h, "peak_temp");
    int64_t duty = compute_duty_v2(temp, sp);
    int64_t peak = (prev_peak < temp) ? temp : prev_peak;
    int64_t ts = host_clock_now_ms();
    host_kv_put(h, "peak_temp", peak);
    host_kv_put(h, "pwm_fan", duty);
    host_kv_put(h, "last_ts", ts);
    if (duty == 100) {
        host_stdout_write(h, "tick:v2:alert");
    }
    return duty;
}

__attribute__((noinline)) static int64_t sensor_filter(int64_t seed, int64_t iters) {
    if (!(0 < iters)) {
        return 0;
    }
    int64_t acc = 0;
    for (int64_t i = 0; i < iters; i++) {
        acc = (acc * 3 + seed + i) & 65535LL;
    }
    return acc;
}

static uint32_t measure_stack_peak_bytes(void) {
    volatile uint32_t *cur = &__stack_bottom;
    volatile uint32_t *top = &__stack_top;
    while (cur < top) {
        if (*cur != 0xA5A5A5A5u) {
            return (uint32_t)((uintptr_t)top - (uintptr_t)cur);
        }
        cur++;
    }
    return 0;
}

void c_main(void) {
    volatile int64_t v_sp = 25;
    volatile int64_t v_t20 = 20, v_t26 = 26, v_t30 = 30, v_t85 = 85;
    volatile int64_t v_seed = 42, v_iters = 1000;

    if (compute_duty_v2(v_t20, v_sp) != 0 ||
        compute_duty_v2(v_t26, v_sp) != 0 ||
        compute_duty_v2(v_t30, v_sp) != 60 ||
        compute_duty_v2(v_t85, v_sp) != 100) {
        fail("golden duty_v2 mismatch");
    }

    McuHost host;
    host.kv_len = 0;
    host.logs = 0;
    host.echo_uart = 0;
    host_kv_put(&host, "adc_temp", v_t85);
    host_kv_put(&host, "cfg_setpoint", v_sp);

    if (control_tick_v2(&host) != 100 ||
        host_kv_get(&host, "peak_temp") != 85 ||
        host.logs != 1) {
        fail("ctrl_v2 alert verification");
    }

    host_kv_put(&host, "adc_temp", v_t30);
    uint64_t t_c0 = read_mtime();
    uint64_t i_c0 = read_minstret();
    int64_t tick_acc = 0;
    for (int iter = 0; iter < 1000; iter++) {
        tick_acc += control_tick_v2(&host);
    }
    uint64_t i_c1 = read_minstret();
    uint64_t t_c1 = read_mtime();
    if (tick_acc != 60000) {
        fail("ctrl_1000 checksum mismatch");
    }

    uint64_t t_f0 = read_mtime();
    uint64_t i_f0 = read_minstret();
    int64_t sf_val = sensor_filter(v_seed, v_iters);
    uint64_t i_f1 = read_minstret();
    uint64_t t_f1 = read_mtime();
    if (sf_val != 36468) {
        fail("sensor_filter golden mismatch");
    }

    uint32_t peak_stack_bytes = measure_stack_peak_bytes();

    uart_puts("BENCH_JSON:{\"target\":\"c-baseline-rv32imac\",\"status\":\"PASS\"");
    uart_puts(",\"ctrl_1000_mtime_ticks\":");
    uart_u64(t_c1 - t_c0);
    uart_puts(",\"ctrl_1000_minstret\":");
    uart_u64(i_c1 - i_c0);
    uart_puts(",\"filter_mtime_ticks\":");
    uart_u64(t_f1 - t_f0);
    uart_puts(",\"filter_minstret\":");
    uart_u64(i_f1 - i_f0);
    uart_puts(",\"filter_result\":");
    uart_u64((uint64_t)sf_val);
    uart_puts(",\"peak_stack_bytes\":");
    uart_u64((uint64_t)peak_stack_bytes);
    uart_puts("}\n");

    qemu_exit(1);
}
