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
#define MODE_CONSOLE            4U

#define STAGE_MAIN              1U
#define STAGE_DONE              2U

// Semihosting (Arm semihosting specification)
#define SYS_OPEN                0x01U
#define SYS_CLOSE               0x02U
#define SYS_WRITEC              0x03U
#define SYS_WRITE0              0x04U
#define SYS_WRITE               0x05U
#define SYS_EXIT                0x18U
#define SYS_EXIT_EXTENDED       0x20U
#define ADP_APPLICATION_EXIT    0x20026U
#define OPEN_MODE_W             4U      // ":tt" for writing: stdout
#define OPEN_MODE_A             8U      // ":tt" for appending: stderr
#define CONSOLE_EXIT_STATUS     3U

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

// One semihosting call: the operation in r0, its argument in r1, the result back in r0
static uint32_t semihost(uint32_t op, uint32_t arg)
{
    register uint32_t r0 __asm("r0") = op;
    register uint32_t r1 __asm("r1") = arg;
    __asm volatile("bkpt #0xab" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

// exit: semihosting SYS_EXIT; Armv6-M and Armv7-M take the reason itself in r1

static void exit_run(void)
{
    (void)semihost(SYS_EXIT, ADP_APPLICATION_EXIT);
}

// console: each console output call the hub serves, one numbered line each, the streams
// changing twice; both handles closed, then SYS_EXIT_EXTENDED with an exit status

static const char tt[] = ":tt";

static uint32_t console_open(uint32_t mode)
{
    const uint32_t block[3] = { (uint32_t)tt, mode, sizeof(tt) - 1U };

    return semihost(SYS_OPEN, (uint32_t)block);
}

static void console_write(uint32_t handle, const char *line, uint32_t length)
{
    const uint32_t block[3] = { handle, (uint32_t)line, length };

    (void)semihost(SYS_WRITE, (uint32_t)block);
}

static void console_close(uint32_t handle)
{
    const uint32_t block[1] = { handle };

    (void)semihost(SYS_CLOSE, (uint32_t)block);
}

#define WRITE(handle, line)     console_write((handle), (line), sizeof(line) - 1U)

static void console_run(void)
{
    static const char writec_line[] = "smoke stdout 2 WRITEC\n";
    const uint32_t exit_block[2] = { ADP_APPLICATION_EXIT, CONSOLE_EXIT_STATUS };

    (void)semihost(SYS_WRITE0, (uint32_t)"smoke stdout 1 WRITE0\n");
    for (const char *c = writec_line; *c != '\0'; c++) {
        (void)semihost(SYS_WRITEC, (uint32_t)c);
    }
    uint32_t out = console_open(OPEN_MODE_W);
    uint32_t err = console_open(OPEN_MODE_A);
    WRITE(out, "smoke stdout 3 WRITE\n");
    WRITE(err, "smoke stderr 1 WRITE\n");
    WRITE(out, "smoke stdout 4 WRITE\n");
    console_close(out);
    console_close(err);
    (void)semihost(SYS_EXIT_EXTENDED, (uint32_t)exit_block);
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
        case MODE_CONSOLE:
            console_run();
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
