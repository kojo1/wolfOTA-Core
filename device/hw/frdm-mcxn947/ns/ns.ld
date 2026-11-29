/* wolfOTA-Core: o4d, the non-secure application on FRDM-MCXN947 (after
 * wolfBoot's 1 KB image header in the BOOT partition). RAM: the non-secure
 * SRAM opened by wolfBoot's SAU (wolfboot/0001: 0x20020000-0x2004DFFF). */
MEMORY
{
    FLASH (rx) : ORIGIN = 0x00060400, LENGTH = 0xC0000 - 0x400 - 0x2000
    RAM (rwx)  : ORIGIN = 0x20020000, LENGTH = 0x2E000
}

SECTIONS
{
    .text :
    {
        _start_text = .;
        KEEP(*(.isr_vector))
        *(.init)
        *(.fini)
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
        _end_text = .;
    } > FLASH

    .ARM :
    {
        __exidx_start = .;
        *(.ARM.exidx*)
        __exidx_end = .;
    } > FLASH

    _stored_data = .;

    .data : AT (_stored_data)
    {
        _start_data = .;
        *(.data*)
        . = ALIGN(4);
        _end_data = .;
    } > RAM

    .bss (NOLOAD) :
    {
        _start_bss = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(8);
        _end_bss = .;
        _end = .;
    } > RAM
}

PROVIDE(_start_heap = _end);
PROVIDE(end = _end);
PROVIDE(_end_stack = ORIGIN(RAM) + LENGTH(RAM));
