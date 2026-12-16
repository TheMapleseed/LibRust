#define _GNU_SOURCE
#include <fenv.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <math.h>
static uint32_t get_mxcsr(void) {
  uint32_t m; __asm__ __volatile__("stmxcsr %0" : "=m"(m)); return m;
}
static uint16_t get_cw(void) {
  uint16_t c; __asm__ __volatile__("fnstcw %0" : "=m"(c)); return c;
}
int main(void) {
  printf("before: cw=0x%x mxcsr=0x%x\n", get_cw(), get_mxcsr());
  int r = feenableexcept(FE_INVALID);
  printf("feenableexcept=%d fegetexcept=0x%x\n", r, fegetexcept());
  printf("after:  cw=0x%x mxcsr=0x%x\n", get_cw(), get_mxcsr());
  printf("mxcsr IM mask bit (bit7)=%d\n", (get_mxcsr()>>7)&1);
  pid_t pid = fork();
  if (pid == 0) {
    feraiseexcept(FE_INVALID);
    printf("survived feraiseexcept\n");
    _exit(0);
  }
  int st; waitpid(pid, &st, 0);
  printf("feraise: signaled=%d sig=%d\n", WIFSIGNALED(st), WIFSIGNALED(st)?WTERMSIG(st):0);
  pid = fork();
  if (pid == 0) {
    fdiv(0.0, 0.0);
    printf("survived fdiv\n");
    _exit(0);
  }
  waitpid(pid, &st, 0);
  printf("fdiv: signaled=%d sig=%d\n", WIFSIGNALED(st), WIFSIGNALED(st)?WTERMSIG(st):0);
  return 0;
}
