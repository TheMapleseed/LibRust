/* Purelibc shim: glibc testsuite <libc-misc.h> without glibc config.h. */
#ifndef _INCLUDE_MISC_H
#define _INCLUDE_MISC_H

#define inhibit_loop_to_libcall \
    __attribute__((__optimize__("-fno-tree-loop-distribute-patterns")))
#define test_cc_inhibit_loop_to_libcall inhibit_loop_to_libcall

#ifdef __clang__
#define cc_inhibit_stack_protector __attribute__((no_stack_protector))
#else
#define cc_inhibit_stack_protector \
    __attribute__((__optimize__("-fno-stack-protector")))
#endif

#define test_inhibit_stack_protector cc_inhibit_stack_protector
#define inhibit_stack_protector cc_inhibit_stack_protector

#endif
