#include "parser.h"

#include <string.h>

// ── Inter-core record queue ───────────────────────────────────────────────────
//
// Single producer (Core 0), single consumer (Core 1). Each side writes only its
// own index.

static struct {
    capture_record_t  records[RECORD_QUEUE_SIZE];
    volatile uint32_t write_idx;
    volatile uint32_t read_idx;
    volatile uint32_t dropped;
} queue;

static void emit_record(const capture_record_t *rec) {
    uint32_t next = (queue.write_idx + 1) & (RECORD_QUEUE_SIZE - 1);
    if (next == queue.read_idx) {
        queue.dropped++;
        return;
    }
    memcpy(&queue.records[queue.write_idx], rec, sizeof(*rec));
    __sync_synchronize();  // Record contents visible before the index moves
    queue.write_idx = next;
}

bool record_dequeue(capture_record_t *out) {
    if (queue.read_idx == queue.write_idx)
        return false;
    __sync_synchronize();
    memcpy(out, &queue.records[queue.read_idx], sizeof(*out));
    queue.read_idx = (queue.read_idx + 1) & (RECORD_QUEUE_SIZE - 1);
    return true;
}

uint32_t records_dropped(void) {
    return queue.dropped;
}

// ── Baud rate tracking ────────────────────────────────────────────────────────

volatile uint32_t current_baud = LDCN_DEFAULT_BAUD;

const baud_entry_t baud_table[] = {
    // Documented in the Logosol drive datasheets
    {0x81,    9600},
    {0x3F,   19200},
    {0x14,   57600},
    {0x0A,  115200},
    {0x27,  125000},
    {0x0F,  312500},
    {0x07,  625000},
    {0x03, 1250000},
    // Sent by the vendor's configuration utility; not in the datasheets
    {0x82,   38400},
    {0x15,  230400},
    {0x13,  250000},
    {0x85,  460800},
    {0x09,  500000},
    {0x06,  921600},
    {0x01, 2500000},
};
const int baud_table_size = sizeof(baud_table) / sizeof(baud_table[0]);

#define CMD_CODE_SET_BAUD    0x0Au
#define CMD_CODE_HARD_RESET  0x0Fu
#define GROUP_ADDRESS_MIN    0x80u

// Called for every complete command with a good checksum.
static void track_baud(const capture_record_t *rec) {
    uint8_t address    = rec->bytes[1];
    uint8_t code       = rec->bytes[2] & 0x0Fu;
    uint8_t data_count = rec->bytes[2] >> 4;

    // A Hard Reset to a group returns those nodes to the default rate. One
    // sent to a single node leaves the rest of the bus where it was.
    if (code == CMD_CODE_HARD_RESET && data_count == 0 &&
        address >= GROUP_ADDRESS_MIN) {
        current_baud = LDCN_DEFAULT_BAUD;
        return;
    }

    // The datasheets allow Set Baud Rate only to a group. The vendor's utility
    // also sends it node by node before changing its own rate, so follow it at
    // any address: the host will be talking at the new rate next.
    if (code == CMD_CODE_SET_BAUD && data_count == 1) {
        uint8_t brd = rec->bytes[3];
        for (int i = 0; i < baud_table_size; i++) {
            if (baud_table[i].brd == brd) {
                current_baud = baud_table[i].baud;
                return;
            }
        }
        // Unknown divisor: keep the current rate rather than guess.
    }
}

// ── Command parser ────────────────────────────────────────────────────────────

void command_parser_init(command_parser_t *p, uint8_t channel) {
    memset(p, 0, sizeof(*p));
    p->state       = CMD_IDLE;
    p->rec.type    = REC_COMMAND;
    p->rec.channel = channel;
}

static void command_begin(command_parser_t *p, uint64_t timestamp_us) {
    p->rec.timestamp_us = timestamp_us;
    p->rec.flags        = 0;
    p->rec.length       = 0;
}

typedef enum {
    STEP_NONE,
    STEP_STARTED,       // This byte was a header and began a command
    STEP_BAD_CHECKSUM,  // Candidate complete but wrong; p->rec holds it
} step_result_t;

static step_result_t command_step(command_parser_t *p, uint8_t byte,
                                  uint64_t timestamp_us, bool framing_error) {
    if (p->state == CMD_IDLE) {
        if (byte != LDCN_HEADER_BYTE) {
            // Noise between commands. Remember a framing error so the next
            // command shows the line was disturbed just before it.
            p->framing_error_pending |= framing_error;
            return STEP_NONE;
        }
        command_begin(p, timestamp_us);
        if (p->framing_error_pending || framing_error)
            p->rec.flags |= REC_FLAG_FRAMING_ERROR;
        p->framing_error_pending = false;
        p->rec.bytes[p->rec.length++] = byte;
        p->state = CMD_ADDRESS;
        return STEP_STARTED;
    }

    if (framing_error)
        p->rec.flags |= REC_FLAG_FRAMING_ERROR;
    p->rec.bytes[p->rec.length++] = byte;

    switch (p->state) {
    case CMD_ADDRESS:
        p->state = CMD_COMMAND;
        break;

    case CMD_COMMAND:
        p->data_remaining = byte >> 4;
        p->state = p->data_remaining ? CMD_DATA : CMD_CHECKSUM;
        break;

    case CMD_DATA:
        if (--p->data_remaining == 0)
            p->state = CMD_CHECKSUM;
        break;

    case CMD_CHECKSUM: {
        uint8_t sum = 0;
        for (int i = 1; i < p->rec.length - 1; i++)
            sum += p->rec.bytes[i];
        if (sum != byte)
            return STEP_BAD_CHECKSUM;

        track_baud(&p->rec);
        emit_record(&p->rec);
        p->state = CMD_IDLE;
        break;
    }

    case CMD_IDLE:
        break;  // Handled above
    }
    return STEP_NONE;
}

// The candidate in p->rec turned out not to be a command, or not a whole one.
// Either a real command was damaged, or the 0xAA that started it was not a
// header at all (0xAA is also a legal address, data or checksum value). Hunt
// for a header among the bytes after its first, so the parser regains step by
// itself. Good commands found on the way are emitted; failed candidates are
// not, because the caller has already reported the enclosing one.
static void hunt_inside_candidate(command_parser_t *p, uint64_t timestamp_us) {
    uint8_t work[LDCN_MAX_DATA_BYTES + 3];
    uint8_t n = p->rec.length - 1;
    memcpy(work, &p->rec.bytes[1], n);

    p->state = CMD_IDLE;
    uint8_t i = 0;
    while (i < n) {
        if (command_step(p, work[i], timestamp_us, false) == STEP_BAD_CHECKSUM) {
            // This inner candidate began inside work[], so resume one byte
            // after its 0xAA.
            i = i + 2 - p->rec.length;
            p->state = CMD_IDLE;
        } else {
            i++;
        }
    }
}

bool command_parser_byte(command_parser_t *p, uint8_t byte,
                         uint64_t timestamp_us, bool framing_error) {
    p->last_byte_us = timestamp_us;

    step_result_t res = command_step(p, byte, timestamp_us, framing_error);
    if (res != STEP_BAD_CHECKSUM)
        return res == STEP_STARTED;

    p->rec.flags |= REC_FLAG_BAD_CHECKSUM;
    emit_record(&p->rec);
    hunt_inside_candidate(p, timestamp_us);
    return p->state != CMD_IDLE;
}

void command_parser_timeout(command_parser_t *p, uint64_t now_us) {
    if (p->state == CMD_IDLE)
        return;
    if ((now_us - p->last_byte_us) < 100000u)
        return;

    p->rec.flags |= REC_FLAG_TRUNCATED;
    emit_record(&p->rec);

    // The line is quiet, so nothing more will arrive to finish any candidate.
    // Keep hunting until no partial one is left; each pass starts a byte
    // later, so this ends.
    while (p->state != CMD_IDLE)
        hunt_inside_candidate(p, p->rec.timestamp_us);
}

// ── Reply collector ───────────────────────────────────────────────────────────

void reply_collector_init(reply_collector_t *r, uint8_t channel) {
    memset(r, 0, sizeof(*r));
    r->channel = channel;
}

void reply_collector_byte(reply_collector_t *r, uint8_t byte,
                          uint64_t timestamp_us, bool framing_error) {
    if (!r->active) {
        r->active           = true;
        r->rec.type         = REC_REPLY;
        r->rec.channel      = r->channel;
        r->rec.timestamp_us = timestamp_us;
        r->rec.flags        = 0;
        r->rec.length       = 0;
    }
    r->last_byte_us = timestamp_us;

    if (framing_error)
        r->rec.flags |= REC_FLAG_FRAMING_ERROR;

    if (r->rec.length < CAPTURE_MAX_BYTES)
        r->rec.bytes[r->rec.length++] = byte;
    else
        r->rec.flags |= REC_FLAG_OVERLONG;
}

void reply_collector_flush(reply_collector_t *r) {
    if (!r->active)
        return;
    r->active = false;

    // The last byte is the sum of all bytes before it. An overlong reply has
    // lost its real checksum byte, so it is not judged.
    if (!(r->rec.flags & REC_FLAG_OVERLONG)) {
        uint8_t sum = 0;
        for (int i = 0; i < r->rec.length - 1; i++)
            sum += r->rec.bytes[i];
        if (r->rec.length < 2 || sum != r->rec.bytes[r->rec.length - 1])
            r->rec.flags |= REC_FLAG_BAD_CHECKSUM;
    }

    emit_record(&r->rec);
}

void reply_collector_timeout(reply_collector_t *r, uint64_t now_us, uint32_t baud) {
    if (!r->active)
        return;
    // Three 10-bit characters at the current rate, plus 1 ms of slack. A node
    // sends its reply as one unbroken run, so a longer gap means it is done.
    uint64_t quiet_us = 1000u + 30000000u / baud;
    if ((now_us - r->last_byte_us) >= quiet_us)
        reply_collector_flush(r);
}
