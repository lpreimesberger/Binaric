    .section .text.init, "ax"
    .global _start
_start:
    la sp, __stack_top

    la t0, __bss_start
    la t1, __bss_end
1:
    bgeu t0, t1, 2f
    sw zero, 0(t0)
    addi t0, t0, 4
    j 1b
2:
    la t0, __stack_bottom
    la t1, __stack_top
    li t2, 0xA5A5A5A5
3:
    bgeu t0, t1, 4f
    sw t2, 0(t0)
    addi t0, t0, 4
    j 3b
4:
    call c_main
5:
    j 5b
