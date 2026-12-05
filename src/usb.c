#include "usb.h"
#include "tusb.h"
#include "pico/time.h"

#include <string.h>

// ── PCAP structures ───────────────────────────────────────────────────────────

// Standard PCAP global header (24 bytes)
typedef struct __attribute__((packed)) {
    uint32_t magic;         // 0xa1b2c3d4 — native byte order, µs timestamps
    uint16_t ver_major;     // 2
    uint16_t ver_minor;     // 4
    int32_t  thiszone;      // 0 (UTC)
    uint32_t sigfigs;       // 0
    uint32_t snaplen;       // 65535
    uint32_t network;       // 147 = DLT_USER0 (custom protocol)
} pcap_global_hdr_t;

// Standard PCAP per-packet header (16 bytes)
typedef struct __attribute__((packed)) {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_pkt_hdr_t;

static const pcap_global_hdr_t global_hdr = {
    .magic     = 0xa1b2c3d4u,
    .ver_major = 2,
    .ver_minor = 4,
    .thiszone  = 0,
    .sigfigs   = 0,
    .snaplen   = 65535,
    .network   = 147,
};

// ── PCAP record emission ──────────────────────────────────────────────────────
//
// Each PCAP packet carries one capture record:
//
//   byte 0   record type   (record_type_t)
//   byte 1   channel       (0 or 1)
//   byte 2   flags         (record_flags_t)
//   byte 3…  bytes exactly as seen on the wire
//
// Timestamps count from sniffer power-on.

#define RECORD_META_BYTES  3
#define PCAP_RECORD_MAX    (sizeof(pcap_pkt_hdr_t) + RECORD_META_BYTES + CAPTURE_MAX_BYTES)

static void send_bytes(const uint8_t *data, uint32_t len) {
    while (len > 0) {
        uint32_t sent = tud_cdc_write(data, len);
        data += sent;
        len  -= sent;
        if (len > 0)
            tud_task();  // Let TinyUSB make room
    }
}

static void emit_pcap_record(const capture_record_t *rec) {
    uint8_t  buf[PCAP_RECORD_MAX];
    uint32_t offset = 0;
    uint32_t payload = RECORD_META_BYTES + rec->length;

    pcap_pkt_hdr_t hdr = {
        .ts_sec   = (uint32_t)(rec->timestamp_us / 1000000u),
        .ts_usec  = (uint32_t)(rec->timestamp_us % 1000000u),
        .incl_len = payload,
        .orig_len = payload,
    };
    memcpy(buf, &hdr, sizeof(hdr));
    offset += sizeof(hdr);

    buf[offset++] = rec->type;
    buf[offset++] = rec->channel;
    buf[offset++] = rec->flags;
    memcpy(buf + offset, rec->bytes, rec->length);
    offset += rec->length;

    send_bytes(buf, offset);
}

// ── Loss reporting ────────────────────────────────────────────────────────────
//
// When the host reads too slowly the record queue fills and Core 0 discards
// records. Say so in the capture itself, so a gap is never mistaken for a
// quiet bus.

static uint32_t dropped_reported = 0;

static void report_drops(void) {
    uint32_t total = records_dropped();
    uint32_t lost  = total - dropped_reported;
    if (lost == 0)
        return;
    dropped_reported = total;

    capture_record_t notice = {
        .timestamp_us = time_us_64(),
        .type         = REC_DROPPED,
        .length       = sizeof(lost),
    };
    memcpy(notice.bytes, &lost, sizeof(lost));
    emit_pcap_record(&notice);
}

// ── USB lifecycle ─────────────────────────────────────────────────────────────

static bool     header_sent = false;
static bool     restart_requested = false;
static bool     unflushed = false;
static uint64_t last_flush_us = 0;

// Throw away records captured while nobody was listening, so a new capture
// starts with fresh traffic instead of whatever filled the queue earlier.
static void discard_queued_records(void) {
    capture_record_t rec;
    while (record_dequeue(&rec)) {}
    dropped_reported = records_dropped();
}

static void send_global_header(void) {
    send_bytes((const uint8_t *)&global_hdr, sizeof(global_hdr));
    tud_cdc_write_flush();
    header_sent = true;
}

void usb_init(void) {
    tusb_init();
}

void usb_task(void) {
    tud_task();

    if (!tud_cdc_connected()) {
        header_sent = false;
        discard_queued_records();
        return;
    }

    if (restart_requested) {
        restart_requested = false;
        tud_cdc_write_clear();
        discard_queued_records();
        header_sent = false;
    }

    if (!header_sent)
        send_global_header();

    // Only take a record off the queue when there is room to send it whole.
    // If the host stalls, records wait in the queue; if it stalls for long,
    // the queue overflows and the loss is counted and reported.
    capture_record_t rec;
    while (tud_cdc_write_available() >= 2 * PCAP_RECORD_MAX) {
        report_drops();
        if (!record_dequeue(&rec))
            break;
        emit_pcap_record(&rec);
        unflushed = true;
    }

    // TinyUSB sends full USB packets on its own. Push out a partial one after
    // 2 ms so the tail of a burst reaches Wireshark promptly.
    uint64_t now = time_us_64();
    if (unflushed && (now - last_flush_us) >= 2000u) {
        tud_cdc_write_flush();
        unflushed     = false;
        last_flush_us = now;
    }
}

// Invoked by TinyUSB when DTR changes (the host opens or closes the port)
void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts) {
    (void)itf; (void)rts;
    if (dtr) {
        // Re-send global header when a new client connects
        header_sent = false;
    }
}

// Host → device control. A single 'S' byte asks for a fresh capture stream:
// pending output is discarded and the PCAP global header is sent again, so the
// host knows exactly where the stream begins. All other bytes are ignored.
void tud_cdc_rx_cb(uint8_t itf) {
    (void)itf;
    uint8_t buf[64];
    while (tud_cdc_available()) {
        uint32_t n = tud_cdc_read(buf, sizeof(buf));
        for (uint32_t i = 0; i < n; i++)
            if (buf[i] == 'S')
                restart_requested = true;
    }
}

void core1_main(void) {
    usb_init();
    while (true)
        usb_task();
}
