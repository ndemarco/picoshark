#include "pico/stdlib.h"
#include "pico/multicore.h"
#include "hardware/pio.h"
#include "hardware/irq.h"
#include "hardware/timer.h"

#include "uart_rx.pio.h"
#include "dma.h"
#include "parser.h"
#include "usb.h"

// ── GPIO pin assignments (Waveshare Pico-2CH-RS485) ───────────────────────────
//
//   CH0 TX: GP0    CH0 RX: GP1    ← tap the host-transmit pair (commands)
//   CH1 TX: GP4    CH1 RX: GP5    ← tap the reply pair
//
// The sniffer never transmits. The TX pins are held at the UART idle level
// (HIGH) so the board's transceivers stay out of transmit.

#define CH0_TX_PIN  0
#define CH0_RX_PIN  1
#define CH1_TX_PIN  4
#define CH1_RX_PIN  5

#define COMMAND_CHANNEL  0
#define REPLY_CHANNEL    1

static void hold_tx_idle(uint pin) {
    gpio_init(pin);
    gpio_put(pin, 1);
    gpio_set_dir(pin, GPIO_OUT);
}

// ── DMA channel assignments ───────────────────────────────────────────────────

#define DMA_CH0  0
#define DMA_CH1  1

// ── PIO state machine assignments ─────────────────────────────────────────────

#define PIO_INST   pio0
#define SM_CH0     0
#define SM_CH1     1

// ── Framing error flags (set in IRQ handler, read by capture loop) ────────────

static volatile bool framing_error_ch0 = false;
static volatile bool framing_error_ch1 = false;

// PIO IRQ handler — irq 0 rel SM0 → PIO IRQ0; irq 0 rel SM1 → PIO IRQ1
static void pio_irq_handler(void) {
    if (pio_interrupt_get(PIO_INST, 0)) {
        pio_interrupt_clear(PIO_INST, 0);
        framing_error_ch0 = true;
    }
    if (pio_interrupt_get(PIO_INST, 1)) {
        pio_interrupt_clear(PIO_INST, 1);
        framing_error_ch1 = true;
    }
}

static bool take_flag(volatile bool *flag) {
    bool was = *flag;
    *flag = false;
    return was;
}

// ── Baud rate switching ───────────────────────────────────────────────────────

static uint32_t applied_baud = LDCN_DEFAULT_BAUD;

static void apply_baud_change(void) {
    uint32_t baud = current_baud;
    if (baud == applied_baud)
        return;
    applied_baud = baud;
    // Both pairs always run at the same rate
    uart_rx_set_baud(PIO_INST, SM_CH0, baud);
    uart_rx_set_baud(PIO_INST, SM_CH1, baud);
}

// ── Core 0: capture loop ──────────────────────────────────────────────────────

static command_parser_t  commands;
static reply_collector_t replies;

static void capture_loop(void) {
    while (true) {
        // Replies first: a reply always finishes before the host starts the
        // next command, so this keeps the two in bus order.
        uint32_t avail = ringbuf_available(&ringbuf_ch1);
        for (uint32_t i = 0; i < avail; i++) {
            uint8_t b = ringbuf_read_byte(&ringbuf_ch1);
            reply_collector_byte(&replies, b, time_us_64(),
                                 take_flag(&framing_error_ch1));
        }

        avail = ringbuf_available(&ringbuf_ch0);
        for (uint32_t i = 0; i < avail; i++) {
            uint8_t b = ringbuf_read_byte(&ringbuf_ch0);
            bool started = command_parser_byte(&commands, b, time_us_64(),
                                               take_flag(&framing_error_ch0));
            // A new command closes whatever reply was still open
            if (started)
                reply_collector_flush(&replies);
        }

        uint64_t now = time_us_64();
        command_parser_timeout(&commands, now);
        reply_collector_timeout(&replies, now, applied_baud);

        apply_baud_change();

        dma_rx_keepalive(&ringbuf_ch0);
        dma_rx_keepalive(&ringbuf_ch1);
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

int main(void) {
    // Clocks & stdlib (sets system clock to 125 MHz)
    stdio_init_all();

    // First thing after boot: park both TX pins at idle
    hold_tx_idle(CH0_TX_PIN);
    hold_tx_idle(CH1_TX_PIN);

    // Launch Core 1 — runs TinyUSB + PCAP output
    multicore_launch_core1(core1_main);

    // Load PIO UART RX program (shared between both state machines)
    uint offset = pio_add_program(PIO_INST, &uart_rx_program);

    uart_rx_program_init(PIO_INST, SM_CH0, offset, CH0_RX_PIN, LDCN_DEFAULT_BAUD);
    uart_rx_program_init(PIO_INST, SM_CH1, offset, CH1_RX_PIN, LDCN_DEFAULT_BAUD);

    // Enable PIO IRQ for framing error detection
    // irq 0 rel on SM0 → PIO IRQ0, on SM1 → PIO IRQ1
    pio_set_irq0_source_enabled(PIO_INST, pis_interrupt0, true);
    pio_set_irq0_source_enabled(PIO_INST, pis_interrupt1, true);
    irq_set_exclusive_handler(PIO0_IRQ_0, pio_irq_handler);
    irq_set_enabled(PIO0_IRQ_0, true);

    // Initialise DMA ring buffers (start immediately)
    dma_rx_init(&ringbuf_ch0, DMA_CH0, PIO_INST, SM_CH0);
    dma_rx_init(&ringbuf_ch1, DMA_CH1, PIO_INST, SM_CH1);

    command_parser_init(&commands, COMMAND_CHANNEL);
    reply_collector_init(&replies, REPLY_CHANNEL);

    // Core 0 runs the capture loop forever
    capture_loop();
}
