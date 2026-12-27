.section .start, "ax"
.global kloader_boot
.code32
kloader_boot:
    cli
    cld
    movl %ebx, %edi                  # PVH start_info

    # Both tables are zero-initialized. Map the low 1 GiB as a
    # writable, supervisor-only huge page.
    movl $0x83, (L3_TABLE)
    movl $L3_TABLE + 3, (L4_TABLE)
    movl $L4_TABLE, %eax
    movl %eax, %cr3
    movl %cr4, %eax
    orl $(1 << 5), %eax              # PAE
    movl %eax, %cr4
    movl $0xC0000080, %ecx
    rdmsr
    orl $(1 << 8), %eax              # EFER.LME
    wrmsr
    movl %cr0, %eax
    orl $(1 << 31), %eax
    movl %eax, %cr0

    lgdtl GDT64_PTR
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %ss
    xorw %ax, %ax
    movw %ax, %gs
    ljmpl $0x08, $long_mode_bsp

.code64
long_mode_bsp:
    movl %edi, %edi                  # zero-extend the 32-bit PVH address
    xorl %ebp, %ebp
    movl BOOTUP_STACK_START(%rip), %esp
    call bsp_start                   # SysV requires RSP % 16 == 8 on entry
    ud2
