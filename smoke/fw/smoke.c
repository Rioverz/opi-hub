/* Hub smoke test image: one Armv6-M image for every STM32 board on the bench

   Bare registers only, reset clock, no interrupt enabled. Without a mode it counts in
   smoke_count, so a halt always finds the core in the loop. A case picks a mode by writing
   the mode block (magic, mode) at 0x20000000 while the core is halted after a reset; main
   clears the magic, so the mode lasts one run and the next reset counts again. */

#include <stdint.h>

#define NOINLINE                __attribute__((noinline))

// Mode block valid mark (bytes SMK1)
#define MODE_MAGIC              0x314B4D53U

#define MODE_NONE               0U
#define MODE_STOPS              1U
#define MODE_EXIT               2U
#define MODE_STACK              3U

#define STAGE_MAIN              1U
#define STAGE_DONE              2U

// Semihosting (Arm semihosting specification)
#define SYS_EXIT                0x18U
#define ADP_APPLICATION_EXIT    0x20026U

typedef struct {
    uint32_t magic;
    uint32_t mode;
    uint32_t stage;
} mode_block_t;

typedef void (*vector_t)(void);

extern uint32_t _estack;
extern uint32_t _sbss;
extern uint32_t _ebss;

void reset_handler(void);
void fault_handler(void);

// Mode block (0x20000000, NOLOAD, kept over a reset)
__attribute__((section(".mode"), used))
volatile mode_block_t mode_block;

volatile uint32_t smoke_count;
// stops: the word the data watchpoint watches
volatile uint32_t stop_watched;

__attribute__((section(".vectors"), used))
static const vector_t vectors[16] = {
    (vector_t)&_estack,
    reset_handler,
    fault_handler,          // NMI
    fault_handler,          // HardFault
    fault_handler,          // MemManage
    fault_handler,          // BusFault
    fault_handler,          // UsageFault
    fault_handler,          // SecureFault
    0, 0, 0,
    fault_handler,          // SVCall
    fault_handler,          // DebugMonitor
    0,
    fault_handler,          // PendSV
    fault_handler,          // SysTick
};

// Any fault stops here, where a halt shows it
void fault_handler(void)
{
    for (;;) {
    }
}

// stops: BKPT #4, then stop_target (a hardware breakpoint), a write of stop_watched (a data
// watchpoint), stop_target again (its breakpoint cleared by then), then the loop (a halt)

NOINLINE void stop_target(void)
{
    smoke_count++;
}

static void stops_run(void)
{
    __asm volatile("bkpt #4");
    stop_target();
    stop_watched++;
    stop_target();
}

// exit: semihosting SYS_EXIT; Armv6-M and Armv7-M take the reason itself in r1

static void exit_run(void)
{
    register uint32_t r0 __asm("r0") = SYS_EXIT;
    register uint32_t r1 __asm("r1") = ADP_APPLICATION_EXIT;
    __asm volatile("bkpt #0xab" : "+r"(r0) : "r"(r1) : "memory");
}

// stack: main -> plain_a -> plain_b -> plain_c, BKPT #1 in plain_c

NOINLINE void plain_c(void)
{
    smoke_count++;
    __asm volatile("bkpt #1");
    smoke_count++;
}

NOINLINE void plain_b(void)
{
    plain_c();
    smoke_count++;
}

NOINLINE void plain_a(void)
{
    plain_b();
    smoke_count++;
}

int main(void)
{
    uint32_t mode = (mode_block.magic == MODE_MAGIC) ? mode_block.mode : MODE_NONE;

    mode_block.magic = 0U;
    if (mode != MODE_NONE) {
        mode_block.stage = STAGE_MAIN;
        switch (mode) {
        case MODE_STOPS:
            stops_run();
            break;
        case MODE_EXIT:
            exit_run();
            break;
        case MODE_STACK:
            plain_a();
            break;
        default:
            break;
        }
        mode_block.stage = STAGE_DONE;
    }
    for (;;) {
        smoke_count++;
    }
}

void reset_handler(void)
{
    for (uint32_t *word = &_sbss; word < &_ebss; word++) {
        *word = 0;
    }
    main();
}
