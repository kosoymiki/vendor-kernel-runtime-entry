/* CFI scaffolding for tcp_md5 on the RMX3709 vendor ABI (5.10.236).
 * Same proven pattern as the other unified-module targets: cfi_init() reads
 * these tables and rewrites mod->init/mod->exit; __cfi_check is a module-local
 * no-op so the vendor CFI runtime does not reject the module's own code.
 */
    .section .ref.text,"ax",%progbits
    .balign 4
    .global init_module.cfi_jt
    .type init_module.cfi_jt, %function
init_module.cfi_jt:
    bti c
    b init_module

    .section .ref.text,"ax",%progbits
    .balign 4
    .global cleanup_module.cfi_jt
    .type cleanup_module.cfi_jt, %function
cleanup_module.cfi_jt:
    bti c
    b cleanup_module

    .section .ref.data,"aw",%progbits
    .balign 8
    .global __cfi_jt_init_module
    .type __cfi_jt_init_module, %object
__cfi_jt_init_module:
    .quad init_module.cfi_jt

    .balign 8
    .global __cfi_jt_cleanup_module
    .type __cfi_jt_cleanup_module, %object
__cfi_jt_cleanup_module:
    .quad cleanup_module.cfi_jt

    .text
    .balign 4
    .global __cfi_check
    .type __cfi_check, %function
__cfi_check:
    bti jc
    ret

    .section .note.GNU-stack,"",%progbits
