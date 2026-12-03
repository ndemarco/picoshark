// Host-side tests for the LDCN command parser and reply collector.
//
//   cc -Wall -Wextra -Isrc tests/test_parser.c src/parser.c -o test_parser && ./test_parser
//
// The parser has no hardware dependencies, so it runs on the build machine.

#include "parser.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

static command_parser_t  commands;
static reply_collector_t replies;
static uint64_t          now_us;

static void reset(void) {
    capture_record_t discard;
    while (record_dequeue(&discard)) {}
    command_parser_init(&commands, 0);
    reply_collector_init(&replies, 1);
    current_baud = LDCN_DEFAULT_BAUD;
    now_us = 1000000;
}

// Feed bytes the way the capture loop does, 520 µs apart (one character at 19200).
static void host_sends(const uint8_t *bytes, int n) {
    for (int i = 0; i < n; i++) {
        now_us += 520;
        if (command_parser_byte(&commands, bytes[i], now_us, false))
            reply_collector_flush(&replies);
    }
}

static void node_sends(const uint8_t *bytes, int n) {
    for (int i = 0; i < n; i++) {
        now_us += 520;
        reply_collector_byte(&replies, bytes[i], now_us, false);
    }
}

static void quiet(uint64_t us) {
    now_us += us;
    command_parser_timeout(&commands, now_us);
    reply_collector_timeout(&replies, now_us, current_baud);
}

static bool next(capture_record_t *rec) {
    return record_dequeue(rec);
}

#define SEND_HOST(...) do { const uint8_t b[] = {__VA_ARGS__}; host_sends(b, sizeof(b)); } while (0)
#define SEND_NODE(...) do { const uint8_t b[] = {__VA_ARGS__}; node_sends(b, sizeof(b)); } while (0)

static void test_command_with_data(void) {
    reset();
    capture_record_t r;
    // Define Status, address 1, mask 0x0F: checksum 0x01 + 0x12 + 0x0F = 0x22
    SEND_HOST(0xAA, 0x01, 0x12, 0x0F, 0x22);
    CHECK(next(&r));
    CHECK(r.type == REC_COMMAND && r.channel == 0 && r.flags == 0);
    CHECK(r.length == 5);
    CHECK(memcmp(r.bytes, (uint8_t[]){0xAA, 0x01, 0x12, 0x0F, 0x22}, 5) == 0);
    CHECK(!next(&r));
}

static void test_command_no_data(void) {
    reset();
    capture_record_t r;
    SEND_HOST(0xAA, 0x01, 0x0E, 0x0F);          // Nop
    CHECK(next(&r) && r.length == 4 && r.flags == 0);
}

static void test_max_length_command(void) {
    reset();
    capture_record_t r;
    uint8_t pkt[19] = {0xAA, 0x01, 0xF4};
    uint8_t sum = 0x01 + 0xF4;
    for (int i = 0; i < 15; i++) {
        pkt[3 + i] = (uint8_t)(i * 17 + 1);
        sum += pkt[3 + i];
    }
    pkt[18] = sum;
    host_sends(pkt, 19);
    CHECK(next(&r) && r.length == 19 && r.flags == 0);
    CHECK(memcmp(r.bytes, pkt, 19) == 0);
}

static void test_bad_checksum(void) {
    reset();
    capture_record_t r;
    SEND_HOST(0xAA, 0x01, 0x12, 0x0F, 0x23);
    CHECK(next(&r) && r.flags == REC_FLAG_BAD_CHECKSUM);
}

static void test_noise_before_header_is_skipped(void) {
    reset();
    capture_record_t r;
    SEND_HOST(0x00, 0x55, 0xAA, 0x01, 0x0E, 0x0F);
    CHECK(next(&r) && r.length == 4 && r.bytes[0] == 0xAA);
    CHECK(!next(&r));
}

static void test_header_value_inside_data(void) {
    reset();
    capture_record_t r;
    // Data byte 0xAA must not restart the parser: 0x01 + 0x12 + 0xAA = 0xBD
    SEND_HOST(0xAA, 0x01, 0x12, 0xAA, 0xBD);
    CHECK(next(&r) && r.length == 5 && r.flags == 0);
    CHECK(!next(&r));
}

static void test_truncated_command(void) {
    reset();
    capture_record_t r;
    SEND_HOST(0xAA, 0x01, 0x24, 0x10);          // 2 data bytes promised, 1 sent
    quiet(50000);
    CHECK(!next(&r));                           // Not yet: under 100 ms
    quiet(60000);
    CHECK(next(&r));
    CHECK(r.flags == REC_FLAG_TRUNCATED && r.length == 4);
    // Parser recovers for the next command
    SEND_HOST(0xAA, 0x01, 0x0E, 0x0F);
    CHECK(next(&r) && r.flags == 0);
}

static void test_reply_ends_on_quiet_line(void) {
    reset();
    capture_record_t r;
    SEND_HOST(0xAA, 0x01, 0x0E, 0x0F);
    SEND_NODE(0x00, 0x00);                      // Status 0, checksum 0
    quiet(1000);
    CHECK(next(&r) && r.type == REC_COMMAND);
    CHECK(!next(&r));                           // 1 ms is inside the allowance
    quiet(2000);
    CHECK(next(&r));
    CHECK(r.type == REC_REPLY && r.channel == 1 && r.flags == 0 && r.length == 2);
}

static void test_reply_ends_on_next_command(void) {
    reset();
    capture_record_t r;
    SEND_HOST(0xAA, 0x01, 0x0E, 0x0F);
    SEND_NODE(0x09, 0x34, 0x12, 0x4F);          // 0x09 + 0x34 + 0x12 = 0x4F
    SEND_HOST(0xAA, 0x02, 0x0E, 0x10);          // No pause before the next command
    CHECK(next(&r) && r.type == REC_COMMAND && r.bytes[1] == 0x01);
    CHECK(next(&r) && r.type == REC_REPLY && r.length == 4 && r.flags == 0);
    CHECK(next(&r) && r.type == REC_COMMAND && r.bytes[1] == 0x02);
    CHECK(!next(&r));
}

static void test_reply_bad_checksum(void) {
    reset();
    capture_record_t r;
    SEND_NODE(0x09, 0x34, 0x12, 0x50);
    quiet(5000);
    CHECK(next(&r) && r.type == REC_REPLY && r.flags == REC_FLAG_BAD_CHECKSUM);
}

static void test_reply_single_byte_is_flagged(void) {
    reset();
    capture_record_t r;
    SEND_NODE(0x00);
    quiet(5000);
    CHECK(next(&r) && r.length == 1 && (r.flags & REC_FLAG_BAD_CHECKSUM));
}

static void test_reply_containing_header_value(void) {
    reset();
    capture_record_t r;
    SEND_NODE(0xAA, 0x01, 0xAB);                // Reply bytes are never parsed as commands
    quiet(5000);
    CHECK(next(&r) && r.type == REC_REPLY && r.length == 3 && r.flags == 0);
    CHECK(!next(&r));
}

static void test_overlong_reply(void) {
    reset();
    capture_record_t r;
    for (int i = 0; i < CAPTURE_MAX_BYTES + 5; i++)
        SEND_NODE(0x01);
    quiet(5000);
    CHECK(next(&r));
    CHECK(r.length == CAPTURE_MAX_BYTES && r.flags == REC_FLAG_OVERLONG);
}

static void test_set_baud_rate(void) {
    reset();
    SEND_HOST(0xAA, 0xFF, 0x1A, 0x0A, 0x23);    // Group 0xFF, divisor 0x0A
    CHECK(current_baud == 115200);
}

static void test_set_baud_followed_at_single_address(void) {
    reset();
    SEND_HOST(0xAA, 0x01, 0x1A, 0x0A, 0x25);    // Vendor utility does this
    CHECK(current_baud == 115200);
}

static void test_hard_reset_to_single_node_keeps_rate(void) {
    reset();
    SEND_HOST(0xAA, 0xFF, 0x1A, 0x03, 0x1C);
    SEND_HOST(0xAA, 0x01, 0x0F, 0x10);
    CHECK(current_baud == 1250000);
}

static void test_resync_after_false_header(void) {
    reset();
    capture_record_t r;
    // "AA 01 2E" looks like a command promising 2 data bytes, but the real
    // command starts right after it.
    SEND_HOST(0xAA, 0x01, 0x2E, 0xAA, 0x01, 0x0E, 0x0F);
    CHECK(next(&r) && (r.flags & REC_FLAG_BAD_CHECKSUM) && r.length == 6);
    CHECK(next(&r) && r.flags == 0 && r.length == 4);
    CHECK(memcmp(r.bytes, (uint8_t[]){0xAA, 0x01, 0x0E, 0x0F}, 4) == 0);
    CHECK(!next(&r));
}

static void test_resync_through_nested_false_headers(void) {
    reset();
    capture_record_t r;
    // Three 0xAA bytes that are not headers, then a real Nop.
    // AA AA 1A AA 5F: outer candidate, bad. Inside it "AA 1A AA 5F ..." is
    // another candidate that swallows the start of the real command and fails.
    SEND_HOST(0xAA, 0xAA, 0x1A, 0xAA, 0x5F, 0xAA, 0x01, 0x0E, 0x0F);
    quiet(150000);                              // Bus falls silent mid-candidate
    bool found = false;
    while (next(&r)) {
        if (r.flags == 0) {
            CHECK(r.length == 4 && r.bytes[1] == 0x01 && r.bytes[2] == 0x0E);
            found = true;
        }
    }
    CHECK(found);
}

static void test_checksum_equal_to_header_value(void) {
    reset();
    capture_record_t r;
    // EEPROM read at address 0x0A: 0x0A + 0x2E + 0x72 + 0x00 = 0xAA
    SEND_HOST(0xAA, 0x0A, 0x2E, 0x72, 0x00, 0xAA);
    SEND_HOST(0xAA, 0x01, 0x0E, 0x0F);
    CHECK(next(&r) && r.flags == 0 && r.length == 6);
    CHECK(next(&r) && r.flags == 0 && r.length == 4);
    CHECK(!next(&r));
}

static void test_set_baud_ignored_on_bad_checksum(void) {
    reset();
    SEND_HOST(0xAA, 0xFF, 0x1A, 0x0A, 0x24);
    CHECK(current_baud == LDCN_DEFAULT_BAUD);
}

static void test_set_baud_unknown_divisor(void) {
    reset();
    SEND_HOST(0xAA, 0xFF, 0x1A, 0x55, 0x6E);
    CHECK(current_baud == LDCN_DEFAULT_BAUD);
}

static void test_hard_reset_restores_default_rate(void) {
    reset();
    SEND_HOST(0xAA, 0xFF, 0x1A, 0x03, 0x1C);
    CHECK(current_baud == 1250000);
    SEND_HOST(0xAA, 0xFF, 0x0F, 0x0E);
    CHECK(current_baud == LDCN_DEFAULT_BAUD);
}

static void test_queue_overflow_is_counted(void) {
    reset();
    uint32_t before = records_dropped();
    for (int i = 0; i < RECORD_QUEUE_SIZE + 9; i++)
        SEND_HOST(0xAA, 0x01, 0x0E, 0x0F);
    // The queue holds one fewer than its size
    CHECK(records_dropped() - before == 10);
    capture_record_t r;
    int held = 0;
    while (next(&r))
        held++;
    CHECK(held == RECORD_QUEUE_SIZE - 1);
}

int main(void) {
    test_command_with_data();
    test_command_no_data();
    test_max_length_command();
    test_bad_checksum();
    test_noise_before_header_is_skipped();
    test_header_value_inside_data();
    test_truncated_command();
    test_reply_ends_on_quiet_line();
    test_reply_ends_on_next_command();
    test_reply_bad_checksum();
    test_reply_single_byte_is_flagged();
    test_reply_containing_header_value();
    test_overlong_reply();
    test_set_baud_rate();
    test_set_baud_followed_at_single_address();
    test_hard_reset_to_single_node_keeps_rate();
    test_resync_after_false_header();
    test_resync_through_nested_false_headers();
    test_checksum_equal_to_header_value();
    test_set_baud_ignored_on_bad_checksum();
    test_set_baud_unknown_divisor();
    test_hard_reset_restores_default_rate();
    test_queue_overflow_is_counted();

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all parser tests passed\n");
    return 0;
}
