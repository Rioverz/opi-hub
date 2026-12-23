/* Hub smoke test image: one Armv6-M image for every STM32 board on the bench

   Bare registers only, reset clock, no interrupt enabled. It counts in smoke_count so a
   halt always finds the core in the loop. */

#include <stdint.h>

extern uint32_t _estack;

volatile uint32_t smoke_count;

void reset_handler(void)
{
    for (;;) {
        smoke_count++;
    }
}

// Any fault stops here, where a halt shows it
static void fault_handler(void)
{
    for (;;) {
    }
}

__attribute__((section(".vectors"), used))
static const void *const vectors[] = {
    &_estack,
    reset_handler,
    fault_handler,          // NMI
    fault_handler,          // HardFault
};
