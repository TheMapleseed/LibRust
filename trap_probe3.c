#define _GNU_SOURCE
#include <fenv.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
static uint32_t rd_mxcsr(void) {
  uint32_t m; __asm__ __volatile__("stmxcsr %0" : "=m"(m)); return m;
}
static void wr_mxcsr(uint32_t m) {
  __asm__ __volatile__("ldmxcsr %0" : : "m"(m));
}
int main(void) {
  uint32_t before = rd_mxcsr();
  feenableexcept(FE_INVALID);
  uint32_t after = rd_mxcsr();
  /* no printf between */
  uint32_t buf[4];
  buf[0] = before; buf[1] = after;
  /* force write ourselves */
  wr_mxcsr(after & ~(1u<<7));
  buf[2] = rd_mxcsr();
  write(1, "mxcsr bytes:\n", 13);
  dprintf(1, "before=0x%x after_feenable=0x%x after_manual=0x%x\n", buf[0], buf[1], buf[2]);
  pid_t pid = fork();
  if (pid == 0) {
    volatile float a = 0.f, b = 0.f;
    a = a / b;
    dprintf(1, "survived\n");
    _exit(0);
  }
  int st; waitpid(pid, &st, 0);
  dprintf(1, "signaled=%d sig=%d\n", WIFSIGNALED(st), WIFSIGNALED(st)?WTERMSIG(st):0);
  return 0;
}
