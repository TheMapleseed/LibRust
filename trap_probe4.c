#include <stdio.h>
#include <stdint.h>
int main(void) {
  uint32_t m = 0x1f00;
  __asm__ __volatile__("ldmxcsr %0" : : "m"(m) : "memory");
  uint32_t g;
  __asm__ __volatile__("stmxcsr %0" : "=m"(g) :: "memory");
  printf("wrote 0x1f00 read back 0x%x\n", g);
  return 0;
}
