ORG 0xc000
SECTION .text
USE16
trampoline:
    jmp short startup_ap
    times 8 - ($ - trampoline) nop
    .page_table: dq 0
    .code: dq 0
    .entry: dq 0

startup_ap:
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov edi, [trampoline.page_table]
    mov cr3, edi
    mov eax, cr4
    or eax, 1 << 5                   ; PAE
    mov cr4, eax
    lgdt [gdtr]
    mov ecx, 0xC0000080
    rdmsr
    or eax, 1 << 11 | 1 << 8         ; EFER.NXE and EFER.LME
    wrmsr
    mov ebx, cr0
    or ebx, 1 << 31 | 1              ; PG and PE
    mov cr0, ebx
    jmp 8:long_mode_ap

USE64
long_mode_ap:
    mov eax, 16
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov ss, ax
    xor eax, eax
    mov gs, ax
    xor ebp, ebp

    ; Supported VMMs expose contiguous APIC IDs 0..63. Read the
    ; initial ID without a stack. Rust checks it against x2APIC.
    mov eax, 1
    cpuid
    shr ebx, 24
    cmp ebx, 64
    jae stop
    mov rsp, [0xc800 + rbx * 8]
    test rsp, rsp
    jz stop
    mov edi, ebx
    mov rsi, [abs trampoline.entry]
    call [abs trampoline.code]
stop:
    cli
    hlt
    jmp stop

ALIGN 8
gdtr:
    dw gdt_end - gdt - 1
    dq gdt
gdt:
    dq 0
    dq 0x00209b0000000000           ; 64-bit code, accessed
    dq 0x0000930000000000           ; writable data, accessed
gdt_end:
