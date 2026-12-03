#pragma once

#include <stdint.h>
#include <stdbool.h>

// LDCN is full-duplex over two RS-485 pairs. The host transmits commands on
// one pair; every node replies on the other, shared pair.
//
//   Command: 0xAA, address, command byte, 0-15 data bytes, checksum
//            checksum = address + command byte + data (0xAA excluded)
//   Reply:   status byte, 0-N item bytes, checksum
//            checksum = status byte + item bytes
//
// A reply carries no header, address or length. Its extent is found from bus
// timing: it ends when the reply pair goes quiet or the host starts the next
// command.

#define LDCN_MAX_DATA_BYTES  15
#define LDCN_HEADER_BYTE     0xAAu
#define LDCN_DEFAULT_BAUD    19200u   // Rate after power-up or Hard Reset

// ── Capture records (Core 0 produces, Core 1 writes them out as PCAP) ─────────

// Longest wire sequence kept in one record. A command is at most 19 bytes. The
// longest documented reply is 31 bytes, and the vendor's utility provokes
// undocumented ones of 62 or more.
#define CAPTURE_MAX_BYTES  128

typedef enum {
    REC_COMMAND = 0,    // Host → nodes; bytes = one command packet
    REC_REPLY   = 1,    // Node → host; bytes = one reply
    REC_DROPPED = 2,    // Sniffer notice; bytes = uint32 LE count of lost records
} record_type_t;

typedef enum {
    REC_FLAG_BAD_CHECKSUM  = 0x01,
    REC_FLAG_TRUNCATED     = 0x04,  // Command stopped arriving before its checksum
    REC_FLAG_FRAMING_ERROR = 0x08,  // A byte arrived with a bad stop bit
    REC_FLAG_OVERLONG      = 0x10,  // Reply exceeded CAPTURE_MAX_BYTES; tail lost
} record_flags_t;

typedef struct {
    uint64_t timestamp_us;              // Since power-on, at the first byte
    uint8_t  type;                      // record_type_t
    uint8_t  channel;                   // 0 = CH0, 1 = CH1
    uint8_t  flags;                     // record_flags_t bitfield
    uint8_t  length;                    // Valid bytes in bytes[]
    uint8_t  bytes[CAPTURE_MAX_BYTES];  // Exactly as seen on the wire
} capture_record_t;

#define RECORD_QUEUE_SIZE  256  // Must be a power of 2

// Dequeue one record into *out. Returns false if the queue is empty. Core 1.
bool record_dequeue(capture_record_t *out);

// Running total of records lost because the queue was full.
uint32_t records_dropped(void);

// ── Command parser (host-transmit pair) ───────────────────────────────────────

typedef enum {
    CMD_IDLE,
    CMD_ADDRESS,
    CMD_COMMAND,
    CMD_DATA,
    CMD_CHECKSUM,
} command_state_t;

typedef struct {
    command_state_t  state;
    capture_record_t rec;
    uint8_t          data_remaining;
    uint64_t         last_byte_us;
    bool             framing_error_pending;
} command_parser_t;

void command_parser_init(command_parser_t *p, uint8_t channel);

// Feed one byte. Returns true if this byte began a new command, which also
// marks the end of any reply still being collected.
bool command_parser_byte(command_parser_t *p, uint8_t byte,
                         uint64_t timestamp_us, bool framing_error);

// Emit a half-received command as truncated once the line has been quiet for
// 100 ms.
void command_parser_timeout(command_parser_t *p, uint64_t now_us);

// ── Reply collector (reply pair) ──────────────────────────────────────────────

typedef struct {
    bool             active;
    uint8_t          channel;
    capture_record_t rec;
    uint64_t         last_byte_us;
} reply_collector_t;

void reply_collector_init(reply_collector_t *r, uint8_t channel);
void reply_collector_byte(reply_collector_t *r, uint8_t byte,
                          uint64_t timestamp_us, bool framing_error);

// Emit the reply collected so far, if any.
void reply_collector_flush(reply_collector_t *r);

// Flush once the reply pair has been quiet for three character times plus 1 ms.
void reply_collector_timeout(reply_collector_t *r, uint64_t now_us, uint32_t baud);

// ── Baud rate tracking ────────────────────────────────────────────────────────

typedef struct {
    uint8_t  brd;           // Divisor byte carried by Set Baud Rate
    uint32_t baud;
} baud_entry_t;

extern const baud_entry_t baud_table[];
extern const int          baud_table_size;

// Rate the bus is believed to run at. Follows Set Baud Rate and Hard Reset
// commands sent to a group address.
extern volatile uint32_t current_baud;
