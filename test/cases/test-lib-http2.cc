#include "gtest/gtest.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "http_parse/hpack.h"
#include "smartdns/http2.h"

class LIBHTTP2 : public ::testing::Test
{
  protected:
	void SetUp() override
	{
		// Create socketpair for communication
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, socks) < 0) {
			perror("socketpair");
			FAIL() << "Failed to create socketpair";
		}

		client_sock = socks[0];
		server_sock = socks[1];

		// Set non-blocking
		fcntl(client_sock, F_SETFL, O_NONBLOCK);
		fcntl(server_sock, F_SETFL, O_NONBLOCK);
	}

	void TearDown() override
	{
		if (client_sock != -1)
			close(client_sock);
		if (server_sock != -1)
			close(server_sock);
	}

	int socks[2];
	int client_sock = -1;
	int server_sock = -1;

	// BIO callbacks
	static int bio_read(void *private_data, uint8_t *buf, int len)
	{
		int fd = *(int *)private_data;
		int ret = read(fd, buf, len);
		if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			errno = EAGAIN;
			return -1;
		}
		return ret;
	}

	static int bio_write(void *private_data, const uint8_t *buf, int len)
	{
		int fd = *(int *)private_data;
		int ret = write(fd, buf, len);
		if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			errno = EAGAIN;
			return -1;
		}
		return ret;
	}

	void WriteServerFrame(uint8_t type, uint8_t flags, uint32_t stream_id, const uint8_t *payload, int len)
	{
		uint8_t frame[256] = {0};
		ASSERT_GE(len, 0);
		ASSERT_LE(len, (int)sizeof(frame) - 9);
		frame[0] = (len >> 16) & 0xff;
		frame[1] = (len >> 8) & 0xff;
		frame[2] = len & 0xff;
		frame[3] = type;
		frame[4] = flags;
		frame[5] = (stream_id >> 24) & 0x7f;
		frame[6] = (stream_id >> 16) & 0xff;
		frame[7] = (stream_id >> 8) & 0xff;
		frame[8] = stream_id & 0xff;
		if (len > 0) {
			memcpy(frame + 9, payload, len);
		}
		ASSERT_EQ(write(server_sock, frame, 9 + len), 9 + len);
	}

	void WriteClientFrame(uint8_t type, uint8_t flags, uint32_t stream_id, const uint8_t *payload, int len)
	{
		uint8_t frame[256] = {0};
		ASSERT_GE(len, 0);
		ASSERT_LE(len, (int)sizeof(frame) - 9);
		frame[0] = (len >> 16) & 0xff;
		frame[1] = (len >> 8) & 0xff;
		frame[2] = len & 0xff;
		frame[3] = type;
		frame[4] = flags;
		frame[5] = (stream_id >> 24) & 0x7f;
		frame[6] = (stream_id >> 16) & 0xff;
		frame[7] = (stream_id >> 8) & 0xff;
		frame[8] = stream_id & 0xff;
		if (len > 0) {
			memcpy(frame + 9, payload, len);
		}
		ASSERT_EQ(write(client_sock, frame, 9 + len), 9 + len);
	}

	void StartClientWithServerSettings(struct http2_ctx *ctx)
	{
		ASSERT_NE(ctx, nullptr);
		WriteServerFrame(0x04, 0, 0, NULL, 0);
		for (int i = 0; i < 20 && http2_ctx_handshake(ctx) != 1; i++) {
			usleep(1000);
		}
	}
};

static int HpackCountHeader(void *ctx, const char *name, const char *value)
{
	int *count = (int *)ctx;
	(*count)++;
	return 0;
}

static int HpackExpectHuffmanHeader(void *ctx, const char *name, const char *value)
{
	int *count = (int *)ctx;
	EXPECT_STREQ(name, "x");
	EXPECT_STREQ(value, "www.example.com");
	(*count)++;
	return 0;
}

static int HpackExpectUafHeader(void *ctx, const char *name, const char *value)
{
	int *count = (int *)ctx;
	EXPECT_STREQ(name, "x-hpack-uaf");
	EXPECT_STREQ(value, "two");
	(*count)++;
	return 0;
}

TEST_F(LIBHTTP2, HpackDecodesHuffmanString)
{
	struct hpack_context hpack;
	/* RFC 7541 C.4.1 Huffman encoding of "www.example.com" */
	const uint8_t block[] = {0x00, 0x01, 'x',  0x8c, 0xf1, 0xe3, 0xc2, 0xe5,
							 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
	int count = 0;

	hpack_init_context(&hpack);
	EXPECT_EQ(hpack_decode_headers(&hpack, block, sizeof(block), HpackExpectHuffmanHeader, &count), 0);
	EXPECT_EQ(count, 1);
	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackRejectsInvalidHuffmanPadding)
{
	/* 'a' is 00011; padding must be at most 7 bits of 1s */
	const uint8_t valid_block[] = {0x00, 0x01, 'x', 0x81, 0x1f};
	const uint8_t zero_padding_block[] = {0x00, 0x01, 'x', 0x81, 0x18};
	const uint8_t long_padding_block[] = {0x00, 0x01, 'x', 0x82, 0x1f, 0xff};
	const uint8_t cut_off_code_block[] = {0x00, 0x01, 'x', 0x82, 0xff, 0xff};
	struct hpack_context hpack;
	int count = 0;

	hpack_init_context(&hpack);
	EXPECT_EQ(hpack_decode_headers(&hpack, valid_block, sizeof(valid_block), HpackCountHeader, &count), 0);
	EXPECT_EQ(count, 1);
	EXPECT_LT(hpack_decode_headers(&hpack, zero_padding_block, sizeof(zero_padding_block), HpackCountHeader, &count),
			  0);
	EXPECT_LT(hpack_decode_headers(&hpack, long_padding_block, sizeof(long_padding_block), HpackCountHeader, &count),
			  0);
	EXPECT_LT(hpack_decode_headers(&hpack, cut_off_code_block, sizeof(cut_off_code_block), HpackCountHeader, &count),
			  0);
	EXPECT_EQ(count, 1);
	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackRejectsOverflowingLiteralStringLength)
{
	struct hpack_context hpack;
	const uint8_t invalid_block[] = {
		0x00, 0x7f, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
	};
	int count = 0;

	hpack_init_context(&hpack);
	EXPECT_LT(hpack_decode_headers(&hpack, invalid_block, sizeof(invalid_block), HpackCountHeader, &count), 0);
	EXPECT_EQ(count, 0);
	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackRejectsOverflowingHuffmanStringLength)
{
	struct hpack_context hpack;
	const uint8_t invalid_block[] = {
		0x00, 0xff, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
	};
	int count = 0;

	hpack_init_context(&hpack);
	EXPECT_LT(hpack_decode_headers(&hpack, invalid_block, sizeof(invalid_block), HpackCountHeader, &count), 0);
	EXPECT_EQ(count, 0);
	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackRejectsDynamicTableSizeAboveLimit)
{
	struct hpack_context hpack;
	const uint8_t at_limit[] = {0x3f, 0xe1, 0xff, 0x03};    /* size update to 65536 */
	const uint8_t above_limit[] = {0x3f, 0xe2, 0xff, 0x03}; /* size update to 65537 */
	int count = 0;

	hpack_init_context(&hpack);
	EXPECT_EQ(hpack_decode_headers(&hpack, at_limit, sizeof(at_limit), HpackCountHeader, &count), 0);
	EXPECT_LT(hpack_decode_headers(&hpack, above_limit, sizeof(above_limit), HpackCountHeader, &count), 0);
	EXPECT_EQ(hpack.max_dynamic_table_size, (size_t)HPACK_MAX_DYNAMIC_TABLE_SIZE);
	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackDynamicTableSizeUpdateMustPrecedeHeaders)
{
	struct hpack_context hpack;
	hpack_init_context(&hpack);

	const uint8_t invalid_block[] = {
		0x40, 0x03, 'x', '-', 'a', 0x01, 'b', /* literal with incremental indexing */
		0x20                                      /* dynamic table size update to zero */
	};
	int count = 0;
	EXPECT_LT(hpack_decode_headers(&hpack, invalid_block, sizeof(invalid_block), HpackCountHeader, &count), 0);

	const uint8_t valid_block[] = {
		0x20,                                    /* dynamic table size update to zero */
		0x40, 0x03, 'x', '-', 'a', 0x01, 'b' /* literal with incremental indexing */
	};
	count = 0;
	EXPECT_EQ(hpack_decode_headers(&hpack, valid_block, sizeof(valid_block), HpackCountHeader, &count), 0);
	EXPECT_EQ(count, 1);

	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackResizeEvictsDynamicEntriesBeforeReuse)
{
	struct hpack_context hpack;
	uint8_t buf[128] = {0};
	hpack_init_context(&hpack);

	ASSERT_GT(hpack_encode_header(&hpack, "x-hpack-sync", "dynamic-value", buf, sizeof(buf)), 0);
	ASSERT_GT(hpack.entry_count, 0);
	ASSERT_GT(hpack.dynamic_table_size, 0U);

	hpack_resize_dynamic_table(&hpack, 0);
	EXPECT_EQ(hpack.entry_count, 0);
	EXPECT_EQ(hpack.dynamic_table_size, 0U);
	EXPECT_EQ(hpack.dynamic_table, nullptr);

	ASSERT_GT(hpack_encode_header(&hpack, "x-hpack-sync", "dynamic-value", buf, sizeof(buf)), 0);
	EXPECT_NE(buf[0], 0xbe);
	EXPECT_EQ(hpack.entry_count, 0);

	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackDecodeIndexedDynamicNameSurvivesEviction)
{
	struct hpack_context hpack;
	uint8_t buf[128] = {0};
	int count = 0;
	hpack_init_context(&hpack);

	ASSERT_GT(hpack_encode_header(&hpack, "x-hpack-uaf", "one", buf, sizeof(buf)), 0);
	ASSERT_EQ(hpack.entry_count, 1);
	hpack.max_dynamic_table_size = hpack.dynamic_table_size;

	const uint8_t reuse_dynamic_name[] = {
		0x7e,              /* literal indexed, name index 62: first dynamic entry */
		0x03, 't', 'w', 'o'
	};
	EXPECT_EQ(hpack_decode_headers(&hpack, reuse_dynamic_name, sizeof(reuse_dynamic_name), HpackExpectUafHeader, &count),
			  0);
	EXPECT_EQ(count, 1);
	EXPECT_EQ(hpack.entry_count, 1);
	EXPECT_STREQ(hpack.dynamic_table->name, "x-hpack-uaf");
	EXPECT_STREQ(hpack.dynamic_table->value, "two");

	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackMultipleInitialSizeUpdatesRefreshTable)
{
	struct hpack_context hpack;
	hpack_init_context(&hpack);

	const uint8_t add_entry[] = {
		0x40, 0x03, 'x', '-', 'a', 0x01, 'b' /* x-a: b */
	};
	int count = 0;
	ASSERT_EQ(hpack_decode_headers(&hpack, add_entry, sizeof(add_entry), HpackCountHeader, &count), 0);
	ASSERT_GT(hpack.entry_count, 0);

	const uint8_t resize_block[] = {
		0x3f, 0xe1, 0x03, /* dynamic table size update to 512 */
		0x20,             /* dynamic table size update to zero */
		0x82              /* :method: GET */
	};
	count = 0;
	EXPECT_EQ(hpack_decode_headers(&hpack, resize_block, sizeof(resize_block), HpackCountHeader, &count), 0);
	EXPECT_EQ(count, 1);
	EXPECT_EQ(hpack.entry_count, 0);
	EXPECT_EQ(hpack.dynamic_table_size, 0U);

	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackShrunkTableRejectsEvictedDynamicIndex)
{
	struct hpack_context hpack;
	hpack_init_context(&hpack);

	const uint8_t add_entry[] = {
		0x40, 0x0c, 'x', '-', 'h', 'p', 'a', 'c', 'k', '-', 's', 'y', 'n', 'c',
		0x0d, 'd', 'y', 'n', 'a', 'm', 'i', 'c', '-', 'v', 'a', 'l', 'u', 'e'
	};
	int count = 0;
	ASSERT_EQ(hpack_decode_headers(&hpack, add_entry, sizeof(add_entry), HpackCountHeader, &count), 0);
	ASSERT_GT(hpack.entry_count, 0);

	hpack_resize_dynamic_table(&hpack, 0);

	const uint8_t indexed_old_dynamic_entry[] = {
		0xbe /* dynamic table index 62 */
	};
	count = 0;
	EXPECT_LT(hpack_decode_headers(&hpack, indexed_old_dynamic_entry, sizeof(indexed_old_dynamic_entry),
								   HpackCountHeader, &count),
			  0);

	hpack_free_context(&hpack);
}

TEST_F(LIBHTTP2, HpackDynamicTableSharedAcrossInterleavedStreams)
{
	struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), (ssize_t)sizeof(preface) - 1);
	WriteClientFrame(0x04, 0, 0, NULL, 0);
	for (int i = 0; i < 50 && http2_ctx_handshake(ctx) != 1; i++) {
		usleep(1000);
	}

	const uint8_t stream1_headers[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86, /* :scheme: http */
		0x40, /* literal header with incremental indexing, new name */
		0x0c, 'x', '-', 'h', 'p', 'a', 'c', 'k', '-', 's', 'y', 'n', 'c',
		0x0d, 'd', 'y', 'n', 'a', 'm', 'i', 'c', '-', 'v', 'a', 'l', 'u', 'e'
	};
	WriteClientFrame(0x01, 0x04, 1, stream1_headers, sizeof(stream1_headers));

	const uint8_t stream3_headers[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86, /* :scheme: http */
		0xbe  /* dynamic table index 62 from stream 1 */
	};
	WriteClientFrame(0x01, 0x05, 3, stream3_headers, sizeof(stream3_headers));

	struct http2_stream *stream1 = nullptr;
	struct http2_stream *stream3 = nullptr;
	for (int i = 0; i < 50 && (stream1 == nullptr || stream3 == nullptr); i++) {
		struct http2_poll_item items[8] = {};
		int count = 0;
		int poll_ret = http2_ctx_poll_readable(ctx, items, 8, &count);
		ASSERT_TRUE(poll_ret == 0 || poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(poll_ret);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				struct http2_stream *accepted = http2_ctx_accept_stream(ctx);
				if (accepted == nullptr) {
					continue;
				}
				if (http2_stream_get_id(accepted) == 1) {
					stream1 = accepted;
				} else if (http2_stream_get_id(accepted) == 3) {
					stream3 = accepted;
				} else {
					http2_stream_close(accepted);
				}
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}

	ASSERT_NE(stream1, nullptr);
	ASSERT_NE(stream3, nullptr);
	EXPECT_STREQ(http2_stream_get_header(stream1, "x-hpack-sync"), "dynamic-value");
	EXPECT_STREQ(http2_stream_get_header(stream3, "x-hpack-sync"), "dynamic-value");
	EXPECT_FALSE(http2_ctx_is_closed(ctx));

	http2_stream_close(stream3);
	http2_stream_close(stream1);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, SettingsHeaderTableSizeEvictsResponseEncoderEntries)
{
	struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), (ssize_t)sizeof(preface) - 1);
	WriteClientFrame(0x04, 0, 0, NULL, 0);
	for (int i = 0; i < 50 && http2_ctx_handshake(ctx) != 1; i++) {
		usleep(1000);
	}

	const uint8_t request_headers[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86  /* :scheme: http */
	};
	WriteClientFrame(0x01, 0x05, 1, request_headers, sizeof(request_headers));

	struct http2_stream *stream = nullptr;
	for (int i = 0; i < 50 && stream == nullptr; i++) {
		struct http2_poll_item items[4] = {};
		int count = 0;
		ASSERT_GE(http2_ctx_poll_readable(ctx, items, 4, &count), 0);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				stream = http2_ctx_accept_stream(ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}
	ASSERT_NE(stream, nullptr);

	struct http2_header_pair headers[] = {{"x-hpack-response", "dynamic-value"}};
	ASSERT_EQ(http2_stream_set_response(stream, 200, headers, 1), 0);
	uint8_t response_buf[512] = {0};
	ssize_t response_len = read(client_sock, response_buf, sizeof(response_buf));
	ASSERT_GT(response_len, 0);
	ASSERT_NE(memchr(response_buf, 0x40, response_len), nullptr);

	const uint8_t settings_zero[] = {
		0x00, 0x01,             /* SETTINGS_HEADER_TABLE_SIZE */
		0x00, 0x00, 0x00, 0x00  /* zero */
	};
	WriteClientFrame(0x04, 0, 0, settings_zero, sizeof(settings_zero));
	{
		int poll_ret = http2_ctx_poll(ctx, NULL, 0, NULL);
		ASSERT_TRUE(poll_ret == 0 || poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(poll_ret);
	}

	http2_stream_close(stream);

	const uint8_t request_headers2[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86  /* :scheme: http */
	};
	WriteClientFrame(0x01, 0x05, 3, request_headers2, sizeof(request_headers2));

	stream = nullptr;
	for (int i = 0; i < 50 && stream == nullptr; i++) {
		struct http2_poll_item items[4] = {};
		int count = 0;
		int poll_ret = http2_ctx_poll_readable(ctx, items, 4, &count);
		ASSERT_TRUE(poll_ret == 0 || poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(poll_ret);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				stream = http2_ctx_accept_stream(ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}
	ASSERT_NE(stream, nullptr);

	ASSERT_EQ(http2_stream_set_response(stream, 200, headers, 1), 0);
	memset(response_buf, 0, sizeof(response_buf));
	response_len = read(client_sock, response_buf, sizeof(response_buf));
	ASSERT_GT(response_len, 0);
	EXPECT_EQ(memchr(response_buf, 0xbe, response_len), nullptr);
	EXPECT_NE(memchr(response_buf, 0x40, response_len), nullptr);

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, SettingsOnNonZeroStreamFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	WriteServerFrame(0x04, 0, 1, NULL, 0);
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);

	http2_ctx_close(ctx);
}

struct HTTP2CountingBio {
	int fd;
	int calls;
};

static int HTTP2CountingBioRead(void *private_data, uint8_t *buf, int len)
{
	auto *bio = (struct HTTP2CountingBio *)private_data;
	bio->calls++;
	int ret = read(bio->fd, buf, len);
	if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
		errno = EAGAIN;
		return -1;
	}
	return ret;
}

static int HTTP2CountingBioWrite(void *private_data, const uint8_t *buf, int len)
{
	auto *bio = (struct HTTP2CountingBio *)private_data;
	bio->calls++;
	int ret = write(bio->fd, buf, len);
	if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
		errno = EAGAIN;
		return -1;
	}
	return ret;
}

/* The DNS client closes a connection by disconnecting the context first; after that the
 * HTTP/2 layer must never call the bio callbacks (they take server_info->lock). */
TEST_F(LIBHTTP2, DisconnectStopsAllBioCalls)
{
	struct HTTP2CountingBio bio = {client_sock, 0};
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", HTTP2CountingBioRead, HTTP2CountingBioWrite, &bio, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);
	struct http2_header_pair headers[] = {{"content-type", "application/dns-message"}, {NULL, NULL}};
	EXPECT_EQ(http2_stream_set_request(stream, "POST", "/dns-query", NULL, headers), 0);
	EXPECT_GT(bio.calls, 0);

	http2_ctx_disconnect(ctx);
	EXPECT_EQ(http2_ctx_is_closed(ctx), 1);
	int calls = bio.calls;

	/* incoming data, polling, writing and closing the stream (RST) must all stay off the bio */
	WriteServerFrame(0x06, 0, 0, (const uint8_t *)"12345678", 8);
	EXPECT_LT(http2_ctx_poll(ctx, NULL, 0, NULL), 0);
	EXPECT_LT(http2_stream_write_body(stream, (const uint8_t *)"x", 1, 1), 0);
	http2_stream_close(stream);
	EXPECT_EQ(bio.calls, calls);

	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, EnablePushSettingIsValidatedBySenderRole)
{
	struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), (ssize_t)sizeof(preface) - 1);
	const uint8_t settings_enable_push[] = {
		0x00, 0x02,             /* SETTINGS_ENABLE_PUSH */
		0x00, 0x00, 0x00, 0x01  /* enabled */
	};
	WriteClientFrame(0x04, 0, 0, settings_enable_push, sizeof(settings_enable_push));

	EXPECT_EQ(http2_ctx_handshake(ctx), 1);
	http2_ctx_close(ctx);

	uint8_t buf[256];
	ASSERT_GT(read(client_sock, buf, sizeof(buf)), 0);
	ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	const uint8_t settings_disable_push[] = {0, 2, 0, 0, 0, 0};
	WriteServerFrame(0x04, 0, 0, settings_disable_push, sizeof(settings_disable_push));
	EXPECT_EQ(http2_ctx_handshake(ctx), 1);
	WriteServerFrame(0x04, 0, 0, settings_enable_push, sizeof(settings_enable_push));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, HeaderTableSizeChangesPrefixNextHeaderBlock)
{
	auto *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	StartClientWithServerSettings(ctx);

	const uint8_t shrink[] = {0, 1, 0, 0, 0, 0};
	const uint8_t grow[] = {0, 1, 0, 0, 0x10, 0};
	WriteServerFrame(0x04, 0, 0, shrink, sizeof(shrink));
	WriteServerFrame(0x04, 0, 0, grow, sizeof(grow));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_EAGAIN);
	uint8_t buf[256];
	ASSERT_GT(read(server_sock, buf, sizeof(buf)), 0);

	struct hpack_context decoder;
	hpack_init_context(&decoder);
	const uint8_t updates[] = {0x20, 0x3f, 0xe1, 0x1f}; /* 0, then 4096 */
	for (int i = 0; i < 2; i++) {
		auto *stream = http2_stream_new(ctx);
		ASSERT_NE(stream, nullptr);
		ASSERT_EQ(http2_stream_set_request(stream, "GET", "/", "http", NULL), 0);
		ssize_t len = read(server_sock, buf, sizeof(buf));
		ASSERT_GT(len, 9);
		ASSERT_EQ(buf[3], 0x01);
		if (i == 0) {
			ASSERT_GT(len, 9 + (ssize_t)sizeof(updates));
			EXPECT_EQ(memcmp(buf + 9, updates, sizeof(updates)), 0);
		} else {
			EXPECT_EQ(buf[9], 0x82); /* :method: GET */
		}
		int count = 0;
		EXPECT_EQ(hpack_decode_headers(&decoder, buf + 9, len - 9, HpackCountHeader, &count), 0);
		EXPECT_EQ(count, 4);
		http2_stream_close(stream);
		ASSERT_EQ(read(server_sock, buf, sizeof(buf)), 13); /* RST_STREAM */
	}
	hpack_free_context(&decoder);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, RejectedHeadersLeaveEncoderTableUnchanged)
{
	auto *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), (ssize_t)sizeof(preface) - 1);
	const uint8_t settings[] = {0, 1, 0, 0, 0, 64, 0, 6, 0, 0, 0, 64};
	WriteClientFrame(0x04, 0, 0, settings, sizeof(settings));
	ASSERT_EQ(http2_ctx_handshake(ctx), 1);
	uint8_t buf[256];
	ASSERT_GT(read(client_sock, buf, sizeof(buf)), 0);

	const uint8_t request[] = {0x82, 0x84, 0x86};
	WriteClientFrame(0x01, 0x05, 1, request, sizeof(request));
	auto *first = http2_ctx_accept_stream(ctx);
	ASSERT_NE(first, nullptr);
	const struct http2_header_pair headers[] = {{"x-kept", "value"}, {"x-new", "new-value"}};
	ASSERT_EQ(http2_stream_set_response(first, 200, headers, 1), 0);
	ssize_t len = read(client_sock, buf, sizeof(buf));
	ASSERT_GT(len, 9);
	struct hpack_context decoder;
	hpack_init_context(&decoder);
	int count = 0;
	ASSERT_EQ(hpack_decode_headers(&decoder, buf + 9, len - 9, HpackCountHeader, &count), 0);
	EXPECT_EQ(count, 2);

	WriteClientFrame(0x01, 0x05, 3, request, sizeof(request));
	auto *second = http2_ctx_accept_stream(ctx);
	ASSERT_NE(second, nullptr);
	const std::string large(100, 'x');
	const struct http2_header_pair rejected[] = {headers[1], {"x-large", large.c_str()}};
	EXPECT_LT(http2_stream_set_response(second, 200, rejected, 2), 0);
	EXPECT_EQ(read(client_sock, buf, sizeof(buf)), -1);
	EXPECT_EQ(errno, EAGAIN);

	WriteClientFrame(0x01, 0x05, 5, request, sizeof(request));
	auto *third = http2_ctx_accept_stream(ctx);
	ASSERT_NE(third, nullptr);
	ASSERT_EQ(http2_stream_set_response(third, 200, headers, 2), 0);
	len = read(client_sock, buf, sizeof(buf));
	ASSERT_GT(len, 11);
	ASSERT_EQ(buf[3], 0x01);
	EXPECT_EQ(buf[10], 0xbe); /* The rejected block did not evict x-kept. */
	count = 0;
	EXPECT_EQ(hpack_decode_headers(&decoder, buf + 9, len - 9, HpackCountHeader, &count), 0);
	EXPECT_EQ(count, 3);
	ASSERT_NE(decoder.dynamic_table, nullptr);
	EXPECT_STREQ(decoder.dynamic_table->name, "x-new");
	hpack_free_context(&decoder);
	http2_stream_close(first);
	http2_stream_close(second);
	http2_stream_close(third);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, SettingsMaxHeaderListSizeLimitsResponseHeaders)
{
	struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), (ssize_t)sizeof(preface) - 1);
	const uint8_t settings_header_list_size[] = {
		0x00, 0x06,             /* SETTINGS_MAX_HEADER_LIST_SIZE */
		0x00, 0x00, 0x00, 0x08  /* very small */
	};
	WriteClientFrame(0x04, 0, 0, settings_header_list_size, sizeof(settings_header_list_size));

	for (int i = 0; i < 50 && http2_ctx_handshake(ctx) != 1; i++) {
		usleep(1000);
	}

	const uint8_t request_headers[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86  /* :scheme: http */
	};
	WriteClientFrame(0x01, 0x05, 1, request_headers, sizeof(request_headers));

	struct http2_stream *stream = nullptr;
	for (int i = 0; i < 50 && stream == nullptr; i++) {
		struct http2_poll_item items[4] = {};
		int count = 0;
		int poll_ret = http2_ctx_poll_readable(ctx, items, 4, &count);
		ASSERT_TRUE(poll_ret == 0 || poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(poll_ret);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				stream = http2_ctx_accept_stream(ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}
	ASSERT_NE(stream, nullptr);

	struct http2_header_pair headers[] = {{"x-large-response-header", "too-large-for-peer"}};
	EXPECT_LT(http2_stream_set_response(stream, 200, headers, 1), 0);

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, Integrated)
{
	std::thread server_thread([this]() {
		// Server logic
		struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			int poll_ret = poll(&pfd, 1, 10);
			if (poll_ret == 0) {
				continue;
			}
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}

		ASSERT_EQ(ret, 1) << "Server handshake failed";

		// Accept stream
		struct http2_stream *stream = nullptr;
		int max_attempts = 200;
		while (max_attempts-- > 0 && !stream) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			poll(&pfd, 1, 100);
			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);
			for (int i = 0; i < count; i++) {
				if (items[i].stream == nullptr && items[i].readable) {
					stream = http2_ctx_accept_stream(ctx);
					if (stream)
						break;
				}
			}
			usleep(20000);
		}
		if (!stream) {
			std::cout << "Server failed to accept stream after timeout" << std::endl;
		}
		ASSERT_NE(stream, nullptr) << "Server failed to accept stream";

		// Read request body
		uint8_t request_body[4096];
		int request_body_len = 0;
		while (!http2_stream_is_end(stream) && request_body_len < (int)sizeof(request_body)) {
			int read_len = http2_stream_read_body(stream, request_body + request_body_len,
												  sizeof(request_body) - request_body_len);
			if (read_len > 0) {
				request_body_len += read_len;
			} else {
				usleep(10000);
			}
		}

		// Send response
		char response[8192];
		int response_len = snprintf(response, sizeof(response), "Echo Response: %.*s", request_body_len, request_body);
		char content_length[32];
		snprintf(content_length, sizeof(content_length), "%d", response_len);
		struct http2_header_pair headers[] = {{"content-type", "text/plain"}, {"content-length", content_length}};
		http2_stream_set_response(stream, 200, headers, 2);
		http2_stream_write_body(stream, (const uint8_t *)response, response_len, 1);

		http2_stream_close(stream);
		http2_ctx_close(ctx);
	});

	std::thread client_thread([this]() {
		usleep(500000); // Wait for server start
		struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 10);
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Client handshake failed";

		// Create stream
		struct http2_stream *stream = http2_stream_new(ctx);
		ASSERT_NE(stream, nullptr);

		// Send request
		const char *request_body = "{\"message\":\"Hello Echo!\"}";
		char content_length[32];
		snprintf(content_length, sizeof(content_length), "%zu", strlen(request_body));
		struct http2_header_pair headers[] = {
			{"content-type", "application/json"}, {"content-length", content_length}, {NULL, NULL}};
		http2_stream_set_request(stream, "POST", "/echo", NULL, headers);
		http2_stream_write_body(stream, (const uint8_t *)request_body, strlen(request_body), 1);

		// Wait for response
		int max_attempts = 200;
		while (max_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 100);

			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);
			if (http2_stream_get_status(stream) > 0)
				break;

			usleep(20000);
		}

		EXPECT_EQ(http2_stream_get_status(stream), 200);

		// Read response
		uint8_t response_body[4096];
		int response_body_len = 0;
		while (!http2_stream_is_end(stream) && response_body_len < (int)sizeof(response_body)) {
			int read_len = http2_stream_read_body(stream, response_body + response_body_len,
												  sizeof(response_body) - response_body_len);
			if (read_len > 0) {
				response_body_len += read_len;
			} else {
				usleep(10000);
			}
		}

		std::string resp((char *)response_body, response_body_len);
		EXPECT_NE(resp.find("Echo Response"), std::string::npos);

		http2_stream_close(stream);
		http2_ctx_close(ctx);
	});

	server_thread.join();
	client_thread.join();
}

TEST_F(LIBHTTP2, ResponseHeadersContinuation)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	auto write_frame = [this](uint8_t type, uint8_t flags, uint32_t stream_id, const uint8_t *payload, int len) {
		uint8_t frame[64] = {0};
		ASSERT_LE(len, (int)sizeof(frame) - 9);
		frame[0] = (len >> 16) & 0xff;
		frame[1] = (len >> 8) & 0xff;
		frame[2] = len & 0xff;
		frame[3] = type;
		frame[4] = flags;
		frame[5] = (stream_id >> 24) & 0x7f;
		frame[6] = (stream_id >> 16) & 0xff;
		frame[7] = (stream_id >> 8) & 0xff;
		frame[8] = stream_id & 0xff;
		if (len > 0) {
			memcpy(frame + 9, payload, len);
		}
		ASSERT_EQ(write(server_sock, frame, 9 + len), 9 + len);
	};

	write_frame(0x04, 0, 0, NULL, 0);
	for (int i = 0; i < 20 && http2_ctx_handshake(ctx) != 1; i++) {
		usleep(1000);
	}

	const uint8_t headers_fragment[] = {0x08};
	const uint8_t continuation_fragment[] = {0x03, '2', '0', '0'};
	write_frame(0x01, 0x01, 1, headers_fragment, sizeof(headers_fragment));
	write_frame(0x09, 0x04, 1, continuation_fragment, sizeof(continuation_fragment));

	for (int i = 0; i < 20 && http2_stream_get_status(stream) != 200; i++) {
		http2_ctx_poll(ctx, NULL, 0, NULL);
		usleep(1000);
	}

	EXPECT_EQ(http2_stream_get_status(stream), 200);
	EXPECT_TRUE(http2_stream_is_end(stream));

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, ResponseDataFragmentsKeepStreamOpenUntilEndStream)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	StartClientWithServerSettings(ctx);

	const uint8_t headers[] = {
		0x08, 0x03, '2', '0', '0', /* :status: 200 */
		0x0f, 0x0d, 0x01, '4'     /* content-length: 4 */
	};
	WriteServerFrame(0x01, 0x04, 1, headers, sizeof(headers));

	const uint8_t first_fragment[] = {0xde, 0xad};
	WriteServerFrame(0x00, 0, 1, first_fragment, sizeof(first_fragment));

	struct http2_poll_item items[10] = {};
	int count = 0;
	ASSERT_EQ(http2_ctx_poll_readable(ctx, items, 10, &count), 0);
	ASSERT_GT(count, 0);

	bool found = false;
	for (int i = 0; i < count; i++) {
		if (items[i].stream == nullptr) {
			continue;
		}

		if (http2_stream_get_id(items[i].stream) == http2_stream_get_id(stream)) {
			found = true;
			uint8_t body[4] = {};
			EXPECT_EQ(http2_stream_get_status(items[i].stream), 200);
			ASSERT_EQ(http2_stream_read_body(items[i].stream, body, sizeof(body)), (int)sizeof(first_fragment));
			EXPECT_EQ(memcmp(body, first_fragment, sizeof(first_fragment)), 0);
			EXPECT_FALSE(http2_stream_is_end(items[i].stream));
		}
		http2_stream_put(items[i].stream);
	}
	ASSERT_TRUE(found);

	memset(items, 0, sizeof(items));
	count = 0;
	ASSERT_EQ(http2_ctx_poll_readable(ctx, items, 10, &count), 0);
	EXPECT_EQ(count, 0);

	const uint8_t second_fragment[] = {0xbe, 0xef};
	WriteServerFrame(0x00, 0x01, 1, second_fragment, sizeof(second_fragment));

	memset(items, 0, sizeof(items));
	count = 0;
	ASSERT_EQ(http2_ctx_poll_readable(ctx, items, 10, &count), 0);
	ASSERT_GT(count, 0);

	found = false;
	for (int i = 0; i < count; i++) {
		if (items[i].stream == nullptr) {
			continue;
		}

		if (http2_stream_get_id(items[i].stream) == http2_stream_get_id(stream)) {
			found = true;
			uint8_t body[4] = {};
			ASSERT_EQ(http2_stream_read_body(items[i].stream, body, sizeof(body)), (int)sizeof(second_fragment));
			EXPECT_EQ(memcmp(body, second_fragment, sizeof(second_fragment)), 0);
			EXPECT_TRUE(http2_stream_is_end(items[i].stream));
		}
		http2_stream_put(items[i].stream);
	}
	ASSERT_TRUE(found);

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, ResponseEndStreamBeforeContentLengthResetsStreamOnly)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	StartClientWithServerSettings(ctx);

	const uint8_t headers[] = {
		0x08, 0x03, '2', '0', '0', /* :status: 200 */
		0x0f, 0x0d, 0x01, '4'     /* content-length: 4 */
	};
	WriteServerFrame(0x01, 0x04, 1, headers, sizeof(headers));

	const uint8_t short_body[] = {0xde, 0xad};
	WriteServerFrame(0x00, 0x01, 1, short_body, sizeof(short_body));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_EAGAIN);

	struct http2_stream *next_stream = http2_stream_new(ctx);
	ASSERT_NE(next_stream, nullptr);

	http2_stream_close(next_stream);
	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, FullyReadEndedRequestIsNotReportedReadableAgain)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	int client_ret = 0;
	int server_ret = 0;
	for (int i = 0; i < 20; i++) {
		client_ret = http2_ctx_handshake(client_ctx);
		server_ret = http2_ctx_handshake(server_ctx);
		if (client_ret == 1 && server_ret == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(client_ret, 1);
	ASSERT_EQ(server_ret, 1);

	const char body[] = "dns-query";
	char content_length[16];
	snprintf(content_length, sizeof(content_length), "%zu", sizeof(body) - 1);
	struct http2_header_pair headers[] = {
		{"content-type", "application/dns-message"}, {"content-length", content_length}, {NULL, NULL}};

	struct http2_stream *client_stream = http2_stream_new(client_ctx);
	ASSERT_NE(client_stream, nullptr);
	ASSERT_EQ(http2_stream_set_request(client_stream, "POST", "/dns-query", NULL, headers), 0);
	ASSERT_EQ(http2_stream_write_body(client_stream, (const uint8_t *)body, sizeof(body) - 1, 1), (int)sizeof(body) - 1);
	int poll_ret = http2_ctx_poll(client_ctx, NULL, 0, NULL);
	ASSERT_TRUE(poll_ret >= 0 || poll_ret == HTTP2_ERR_EAGAIN);

	struct http2_stream *server_stream = nullptr;
	for (int i = 0; i < 20 && server_stream == nullptr; i++) {
		struct http2_poll_item items[4];
		int count = 0;
		ASSERT_GE(http2_ctx_poll_readable(server_ctx, items, 4, &count), 0);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				server_stream = http2_ctx_accept_stream(server_ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}
	ASSERT_NE(server_stream, nullptr);

	uint8_t buf[32];
	ASSERT_EQ(http2_stream_read_body(server_stream, buf, sizeof(buf)), (int)sizeof(body) - 1);
	EXPECT_TRUE(http2_stream_is_end(server_stream));

	struct http2_poll_item items[4];
	int count = 0;
	ASSERT_GE(http2_ctx_poll_readable(server_ctx, items, 4, &count), 0);
	EXPECT_EQ(count, 0);
	for (int i = 0; i < count; i++) {
		if (items[i].stream != nullptr) {
			http2_stream_put(items[i].stream);
		}
	}

	http2_stream_close(server_stream);
	http2_stream_close(client_stream);
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, InvalidCompressedEndedRequestIsNotReportedReadableAgain)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	int client_ret = 0;
	int server_ret = 0;
	for (int i = 0; i < 20; i++) {
		client_ret = http2_ctx_handshake(client_ctx);
		server_ret = http2_ctx_handshake(server_ctx);
		if (client_ret == 1 && server_ret == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(client_ret, 1);
	ASSERT_EQ(server_ret, 1);

	const char body[] = "not-a-gzip-body";
	char content_length[16];
	snprintf(content_length, sizeof(content_length), "%zu", sizeof(body) - 1);
	struct http2_header_pair headers[] = {{"content-type", "application/dns-message"},
										  {"content-length", content_length},
										  {"content-encoding", "gzip"},
										  {NULL, NULL}};

	struct http2_stream *client_stream = http2_stream_new(client_ctx);
	ASSERT_NE(client_stream, nullptr);
	ASSERT_EQ(http2_stream_set_request(client_stream, "POST", "/dns-query", NULL, headers), 0);
	ASSERT_EQ(http2_stream_write_body(client_stream, (const uint8_t *)body, sizeof(body) - 1, 1),
			  (int)sizeof(body) - 1);
	int poll_ret = http2_ctx_poll(client_ctx, NULL, 0, NULL);
	ASSERT_TRUE(poll_ret >= 0 || poll_ret == HTTP2_ERR_EAGAIN);

	struct http2_stream *server_stream = nullptr;
	for (int i = 0; i < 20 && server_stream == nullptr; i++) {
		struct http2_poll_item items[4];
		int count = 0;
		ASSERT_GE(http2_ctx_poll_readable(server_ctx, items, 4, &count), 0);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				server_stream = http2_ctx_accept_stream(server_ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}
	ASSERT_NE(server_stream, nullptr);
	EXPECT_TRUE(http2_stream_is_remote_end(server_stream));

	uint8_t buf[32];
	errno = 0;
	ASSERT_LT(http2_stream_read_body(server_stream, buf, sizeof(buf)), 0);
	EXPECT_EQ(errno, EINVAL);

	struct http2_poll_item items[4];
	int count = 0;
	ASSERT_GE(http2_ctx_poll_readable(server_ctx, items, 4, &count), 0);
	EXPECT_EQ(count, 0);
	for (int i = 0; i < count; i++) {
		if (items[i].stream != nullptr) {
			http2_stream_put(items[i].stream);
		}
	}

	http2_stream_close(server_stream);
	http2_stream_close(client_stream);
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, UnsupportedContentEncodingReadsRawBody)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	int client_ret = 0;
	int server_ret = 0;
	for (int i = 0; i < 20; i++) {
		client_ret = http2_ctx_handshake(client_ctx);
		server_ret = http2_ctx_handshake(server_ctx);
		if (client_ret == 1 && server_ret == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(client_ret, 1);
	ASSERT_EQ(server_ret, 1);

	const char body[] = "raw-body";
	char content_length[16];
	snprintf(content_length, sizeof(content_length), "%zu", sizeof(body) - 1);
	struct http2_header_pair headers[] = {{"content-type", "application/dns-message"},
										  {"content-length", content_length},
										  {"content-encoding", "br"},
										  {NULL, NULL}};

	struct http2_stream *client_stream = http2_stream_new(client_ctx);
	ASSERT_NE(client_stream, nullptr);
	ASSERT_EQ(http2_stream_set_request(client_stream, "POST", "/dns-query", NULL, headers), 0);
	ASSERT_EQ(http2_stream_write_body(client_stream, (const uint8_t *)body, sizeof(body) - 1, 1),
			  (int)sizeof(body) - 1);
	int poll_ret = http2_ctx_poll(client_ctx, NULL, 0, NULL);
	ASSERT_TRUE(poll_ret >= 0 || poll_ret == HTTP2_ERR_EAGAIN);

	struct http2_stream *server_stream = nullptr;
	for (int i = 0; i < 20 && server_stream == nullptr; i++) {
		struct http2_poll_item items[4];
		int count = 0;
		ASSERT_GE(http2_ctx_poll_readable(server_ctx, items, 4, &count), 0);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				server_stream = http2_ctx_accept_stream(server_ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}
	ASSERT_NE(server_stream, nullptr);

	uint8_t buf[32] = {0};
	ASSERT_EQ(http2_stream_read_body(server_stream, buf, sizeof(buf)), (int)sizeof(body) - 1);
	EXPECT_EQ(memcmp(buf, body, sizeof(body) - 1), 0);
	EXPECT_TRUE(http2_stream_is_end(server_stream));

	http2_stream_close(server_stream);
	http2_stream_close(client_stream);
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, PollReturnsResponseBeforeGoawayEof)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	auto write_frame = [this](uint8_t type, uint8_t flags, uint32_t stream_id, const uint8_t *payload, int len) {
		uint8_t frame[64] = {0};
		ASSERT_LE(len, (int)sizeof(frame) - 9);
		frame[0] = (len >> 16) & 0xff;
		frame[1] = (len >> 8) & 0xff;
		frame[2] = len & 0xff;
		frame[3] = type;
		frame[4] = flags;
		frame[5] = (stream_id >> 24) & 0x7f;
		frame[6] = (stream_id >> 16) & 0xff;
		frame[7] = (stream_id >> 8) & 0xff;
		frame[8] = stream_id & 0xff;
		if (len > 0) {
			memcpy(frame + 9, payload, len);
		}
		ASSERT_EQ(write(server_sock, frame, 9 + len), 9 + len);
	};

	write_frame(0x04, 0, 0, NULL, 0);
	for (int i = 0; i < 20 && http2_ctx_handshake(ctx) != 1; i++) {
		usleep(1000);
	}

	const uint8_t headers_fragment[] = {0x08};
	const uint8_t continuation_fragment[] = {0x03, '2', '0', '0'};
	write_frame(0x01, 0x01, 1, headers_fragment, sizeof(headers_fragment));
	write_frame(0x09, 0x04, 1, continuation_fragment, sizeof(continuation_fragment));
	const uint8_t goaway_payload[] = {0, 0, 0, 1, 0, 0, 0, 0};
	write_frame(0x07, 0, 0, goaway_payload, sizeof(goaway_payload));
	ASSERT_EQ(shutdown(server_sock, SHUT_WR), 0);

	struct http2_poll_item items[10] = {};
	int count = 0;
	int ret = http2_ctx_poll_readable(ctx, items, 10, &count);
	EXPECT_EQ(ret, 0);
	ASSERT_GT(count, 0);

	bool found = false;
	for (int i = 0; i < count; i++) {
		if (items[i].stream == nullptr) {
			continue;
		}

		if (http2_stream_get_id(items[i].stream) == http2_stream_get_id(stream)) {
			found = true;
			EXPECT_TRUE(items[i].readable);
			EXPECT_EQ(http2_stream_get_status(items[i].stream), 200);
			EXPECT_TRUE(http2_stream_is_end(items[i].stream));
		}
		http2_stream_put(items[i].stream);
	}
	EXPECT_TRUE(found);

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, GoawayKeepsStreamsThroughLastStreamId)
{
	auto *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	StartClientWithServerSettings(ctx);
	auto *first = http2_stream_new(ctx);
	auto *second = http2_stream_new(ctx);
	auto *third = http2_stream_new(ctx);
	for (auto *stream : {first, second, third}) {
		ASSERT_NE(stream, nullptr);
		ASSERT_EQ(http2_stream_set_request(stream, "POST", "/dns-query", NULL, NULL), 0);
	}

	uint8_t buf[32];
	const uint8_t goaway[] = {0x80, 0, 0, 3, 0, 0, 0, 0};
	WriteServerFrame(0x07, 0, 0, goaway, sizeof(goaway));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_EAGAIN);
	EXPECT_FALSE(http2_ctx_is_closed(ctx));
	EXPECT_EQ(http2_stream_new(ctx), nullptr);
	EXPECT_EQ(errno, ECONNRESET);
	EXPECT_EQ(http2_stream_read_body(third, buf, sizeof(buf)), -1);
	EXPECT_EQ(errno, ECONNRESET);
	EXPECT_FALSE(http2_stream_is_end(second));

	const uint8_t final_goaway[] = {0, 0, 0, 1, 0, 0, 0, 0};
	WriteServerFrame(0x07, 0, 0, final_goaway, sizeof(final_goaway));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_EAGAIN);
	EXPECT_EQ(http2_stream_read_body(second, buf, sizeof(buf)), -1);
	EXPECT_EQ(errno, ECONNRESET);

	const uint8_t body[] = {'d', 'n', 's'};
	EXPECT_EQ(http2_stream_write_body(first, body, sizeof(body), 1), (int)sizeof(body));
	const uint8_t headers[] = {0x88}; /* :status: 200 */
	WriteServerFrame(0x01, 0x04, 1, headers, sizeof(headers));
	WriteServerFrame(0x00, 0x01, 1, body, sizeof(body));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_EAGAIN);
	ASSERT_EQ(http2_stream_read_body(first, buf, sizeof(buf)), (int)sizeof(body));
	EXPECT_EQ(memcmp(buf, body, sizeof(body)), 0);

	for (auto *stream : {first, second, third}) {
		http2_stream_close(stream);
	}
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, PaddedDataStripsPaddingAndCreditsEntireFrame)
{
	auto *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	StartClientWithServerSettings(ctx);
	auto *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);
	uint8_t buf[256];
	ASSERT_GT(read(server_sock, buf, sizeof(buf)), 0);

	const uint8_t headers[] = {0x88, 0x0f, 0x0d, 0x01, '3'}; /* 200, content-length: 3 */
	const uint8_t body[] = {2, 'd', 'n', 0, 0};
	const uint8_t tail[] = {'s'};
	const uint8_t padding[] = {2, 0, 0};
	WriteServerFrame(0x01, 0x04, 1, headers, sizeof(headers));
	WriteServerFrame(0x00, 0x08, 1, body, sizeof(body));
	WriteServerFrame(0x00, 0, 1, tail, sizeof(tail));
	WriteServerFrame(0x00, 0x09, 1, padding, sizeof(padding));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_EAGAIN);
	ASSERT_EQ(http2_stream_read_body(stream, buf, sizeof(buf)), 3);
	EXPECT_EQ(memcmp(buf, "dns", 3), 0);
	EXPECT_EQ(http2_stream_read_body(stream, buf, sizeof(buf)), 0);
	ASSERT_EQ(read(server_sock, buf, sizeof(buf)), 65);
	const uint8_t increments[] = {5, 5, 1, 1, 3};
	for (size_t i = 0; i < sizeof(increments); i++) {
		EXPECT_EQ(buf[13 * i + 3], 0x08);
		EXPECT_EQ(buf[13 * i + 8], i % 2);
		EXPECT_EQ(buf[13 * i + 12], increments[i]);
	}
	http2_stream_close(stream);
	stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);
	const uint8_t invalid_padding[] = {2, 0};
	WriteServerFrame(0x01, 0x04, 3, headers, sizeof(headers));
	WriteServerFrame(0x00, 0x08, 3, invalid_padding, sizeof(invalid_padding));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, RequestHostHeaderOverridesAuthority)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("1.1.1.1", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	struct http2_ctx *server_ctx = http2_ctx_server_new("local-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(server_ctx, nullptr);

	int client_ret = 0;
	int server_ret = 0;
	for (int i = 0; i < 50; i++) {
		server_ret = http2_ctx_handshake(server_ctx);
		client_ret = http2_ctx_handshake(client_ctx);
		if (client_ret == 1 && server_ret == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(client_ret, 1);
	ASSERT_EQ(server_ret, 1);

	struct http2_stream *client_stream = http2_stream_new(client_ctx);
	ASSERT_NE(client_stream, nullptr);
	struct http2_header_pair headers[] = {{"host", "cloudflare-dns.com"}, {NULL, NULL}};
	ASSERT_EQ(http2_stream_set_request(client_stream, "GET", "/dns-query", NULL, headers), 0);

	struct http2_stream *server_stream = nullptr;
	for (int i = 0; i < 50 && server_stream == nullptr; i++) {
		struct http2_poll_item items[10] = {};
		int count = 0;
		http2_ctx_poll(server_ctx, items, 10, &count);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				server_stream = http2_ctx_accept_stream(server_ctx);
			}
			if (items[j].stream) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}

	ASSERT_NE(server_stream, nullptr);
	EXPECT_STREQ(http2_stream_get_header(server_stream, ":authority"), "cloudflare-dns.com");
	EXPECT_EQ(http2_stream_get_header(server_stream, "host"), nullptr);

	http2_stream_close(server_stream);
	http2_stream_close(client_stream);
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, InvalidPingLengthFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	auto write_frame = [this](uint8_t type, uint8_t flags, uint32_t stream_id, const uint8_t *payload, int len) {
		uint8_t frame[64] = {0};
		ASSERT_LE(len, (int)sizeof(frame) - 9);
		frame[0] = (len >> 16) & 0xff;
		frame[1] = (len >> 8) & 0xff;
		frame[2] = len & 0xff;
		frame[3] = type;
		frame[4] = flags;
		frame[5] = (stream_id >> 24) & 0x7f;
		frame[6] = (stream_id >> 16) & 0xff;
		frame[7] = (stream_id >> 8) & 0xff;
		frame[8] = stream_id & 0xff;
		if (len > 0) {
			memcpy(frame + 9, payload, len);
		}
		ASSERT_EQ(write(server_sock, frame, 9 + len), 9 + len);
	};

	write_frame(0x04, 0, 0, NULL, 0);
	for (int i = 0; i < 20 && http2_ctx_handshake(ctx) != 1; i++) {
		usleep(1000);
	}

	const uint8_t ping_payload[] = {0};
	write_frame(0x06, 0, 0, ping_payload, sizeof(ping_payload));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, WriteBodyReturnsPayloadLengthForMultiFrameBody)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	auto write_frame = [this](uint8_t type, uint8_t flags, uint32_t stream_id, const uint8_t *payload, int len) {
		uint8_t frame[64] = {0};
		ASSERT_LE(len, (int)sizeof(frame) - 9);
		frame[0] = (len >> 16) & 0xff;
		frame[1] = (len >> 8) & 0xff;
		frame[2] = len & 0xff;
		frame[3] = type;
		frame[4] = flags;
		frame[5] = (stream_id >> 24) & 0x7f;
		frame[6] = (stream_id >> 16) & 0xff;
		frame[7] = (stream_id >> 8) & 0xff;
		frame[8] = stream_id & 0xff;
		if (len > 0) {
			memcpy(frame + 9, payload, len);
		}
		ASSERT_EQ(write(server_sock, frame, 9 + len), 9 + len);
	};

	write_frame(0x04, 0, 0, NULL, 0);
	for (int i = 0; i < 20 && http2_ctx_handshake(ctx) != 1; i++) {
		usleep(1000);
	}

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);
	struct http2_header_pair headers[] = {{"content-type", "application/dns-message"}, {NULL, NULL}};
	ASSERT_EQ(http2_stream_set_request(stream, "POST", "/dns-query", NULL, headers), 0);

	std::vector<uint8_t> body(20000);
	for (size_t i = 0; i < body.size(); i++) {
		body[i] = (uint8_t)(i & 0xff);
	}

	EXPECT_EQ(http2_stream_write_body(stream, body.data(), body.size(), 1), (int)body.size());

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, ContinuationWithoutHeadersFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t payload[] = {0x00};
	WriteServerFrame(0x09, 0x04, 1, payload, sizeof(payload));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, HeadersInterruptedByDataFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t headers_fragment[] = {0x08};
	const uint8_t data_payload[] = {0x01};
	WriteServerFrame(0x01, 0, 1, headers_fragment, sizeof(headers_fragment));
	WriteServerFrame(0x00, 0, 1, data_payload, sizeof(data_payload));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, SettingsAckWithPayloadFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t settings_payload[] = {0x00, 0x03, 0x00, 0x00, 0x00, 0x64};
	WriteServerFrame(0x04, 0x01, 0, settings_payload, sizeof(settings_payload));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, SettingsEnablePushInvalidValueFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t settings_payload[] = {0x00, 0x02, 0x00, 0x00, 0x00, 0x02};
	WriteServerFrame(0x04, 0, 0, settings_payload, sizeof(settings_payload));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, WindowUpdateZeroIncrementFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t window_update_payload[] = {0x00, 0x00, 0x00, 0x00};
	WriteServerFrame(0x08, 0, 0, window_update_payload, sizeof(window_update_payload));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, InvalidStreamWindowUpdatesResetOnlyAffectedStreams)
{
	auto *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	StartClientWithServerSettings(ctx);
	auto *zero = http2_stream_new(ctx);
	auto *overflow = http2_stream_new(ctx);
	auto *sibling = http2_stream_new(ctx);
	for (auto *stream : {zero, overflow, sibling}) {
		ASSERT_NE(stream, nullptr);
		ASSERT_EQ(http2_stream_set_request(stream, "GET", "/", NULL, NULL), 0);
	}
	uint8_t buf[256];
	ASSERT_GT(read(server_sock, buf, sizeof(buf)), 0);

	const uint8_t zero_increment[] = {0, 0, 0, 0};
	const uint8_t max_increment[] = {0x7f, 0xff, 0xff, 0xff};
	WriteServerFrame(0x08, 0, 1, zero_increment, sizeof(zero_increment));
	WriteServerFrame(0x08, 0, 3, max_increment, sizeof(max_increment));
	const uint8_t headers[] = {0x88}; /* :status: 200 */
	const uint8_t body[] = {'x'};
	WriteServerFrame(0x01, 0x04, 5, headers, sizeof(headers));
	WriteServerFrame(0x00, 0x01, 5, body, sizeof(body));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_EAGAIN);
	for (auto *stream : {zero, overflow}) {
		EXPECT_EQ(http2_stream_read_body(stream, buf, sizeof(buf)), -1);
		EXPECT_EQ(errno, EPROTO);
	}
	ASSERT_EQ(http2_stream_read_body(sibling, buf, sizeof(buf)), 1);
	EXPECT_EQ(buf[0], 'x');
	ASSERT_EQ(read(server_sock, buf, sizeof(buf)), 39);
	EXPECT_EQ(buf[3], 0x03);
	EXPECT_EQ(buf[8], 1);
	EXPECT_EQ(buf[12], 1); /* PROTOCOL_ERROR */
	EXPECT_EQ(buf[16], 0x03);
	EXPECT_EQ(buf[21], 3);
	EXPECT_EQ(buf[25], 3); /* FLOW_CONTROL_ERROR */

	for (auto *stream : {zero, overflow, sibling}) {
		http2_stream_close(stream);
	}
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, RstStreamOnConnectionStreamFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t rst_payload[] = {0x00, 0x00, 0x00, 0x00};
	WriteServerFrame(0x03, 0, 0, rst_payload, sizeof(rst_payload));

	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, DataAfterEndStreamFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	const uint8_t headers_fragment[] = {0x08, 0x03, '2', '0', '0'};
	WriteServerFrame(0x01, 0x05, 1, headers_fragment, sizeof(headers_fragment));
	for (int i = 0; i < 20 && http2_stream_get_status(stream) != 200; i++) {
		http2_ctx_poll(ctx, NULL, 0, NULL);
		usleep(1000);
	}
	ASSERT_EQ(http2_stream_get_status(stream), 200);

	const uint8_t data_payload[] = {0x01};
	WriteServerFrame(0x00, 0, 1, data_payload, sizeof(data_payload));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, DataAfterLocallyClosedStreamDoesNotFailConnection)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	const uint8_t headers_fragment[] = {0x08, 0x03, '2', '0', '0'};
	const uint8_t data_payload[] = {0x2a};
	WriteServerFrame(0x01, 0x04, 1, headers_fragment, sizeof(headers_fragment));
	WriteServerFrame(0x00, 0x01, 1, data_payload, sizeof(data_payload));

	uint8_t body[8] = {0};
	int body_len = -1;
	for (int i = 0; i < 20 && body_len <= 0; i++) {
		http2_ctx_poll(ctx, NULL, 0, NULL);
		body_len = http2_stream_read_body(stream, body, sizeof(body));
		if (body_len <= 0) {
			usleep(1000);
		}
	}
	ASSERT_EQ(body_len, 1);
	EXPECT_EQ(body[0], 0x2a);
	EXPECT_EQ(http2_stream_read_body(stream, body, sizeof(body)), 0);

	http2_stream_close(stream);

	const uint8_t late_data[] = {0x11};
	WriteServerFrame(0x00, 0, 1, late_data, sizeof(late_data));
	int late_poll_ret = http2_ctx_poll(ctx, NULL, 0, NULL);
	EXPECT_TRUE(late_poll_ret == 0 || late_poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(late_poll_ret);

	struct http2_stream *next_stream = http2_stream_new(ctx);
	ASSERT_NE(next_stream, nullptr);
	const uint8_t next_headers_fragment[] = {0x08, 0x03, '2', '0', '0'};
	WriteServerFrame(0x01, 0x05, 3, next_headers_fragment, sizeof(next_headers_fragment));
	for (int i = 0; i < 20 && http2_stream_get_status(next_stream) != 200; i++) {
		http2_ctx_poll(ctx, NULL, 0, NULL);
		usleep(1000);
	}
	EXPECT_EQ(http2_stream_get_status(next_stream), 200);

	http2_stream_close(next_stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, OversizedBodyReturnsConnectionCreditAndReleasesSlot)
{
	struct http2_settings settings = {};
	settings.max_concurrent_streams = 1;
	settings.recv_body_limit = 4;
	auto *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &settings);
	ASSERT_NE(ctx, nullptr);

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), sizeof(preface) - 1);
	WriteClientFrame(0x04, 0, 0, nullptr, 0);
	ASSERT_EQ(http2_ctx_handshake(ctx), 1);
	uint8_t output[128];
	ASSERT_GT(read(client_sock, output, sizeof(output)), 0); // Drain SETTINGS and ACK.

	const uint8_t headers[] = {0x83, 0x84, 0x86}; // POST / over HTTP.
	const uint8_t body[] = {1, 2, 3, 4};
	WriteClientFrame(0x01, 0x04, 1, headers, sizeof(headers));
	WriteClientFrame(0x00, 0, 1, body, 1);
	ASSERT_EQ(http2_ctx_poll(ctx, nullptr, 0, nullptr), HTTP2_ERR_EAGAIN);
	ASSERT_EQ(read(client_sock, output, sizeof(output)), 26); // Two WINDOW_UPDATEs.

	WriteClientFrame(0x00, 0, 1, body, sizeof(body));
	WriteClientFrame(0x00, 0x01, 1, body, 2); // DATA already in flight when reset.
	WriteClientFrame(0x01, 0x05, 3, headers, sizeof(headers));
	auto *stream = http2_ctx_accept_stream(ctx);
	ASSERT_EQ(http2_stream_get_id(stream), 3);
	const uint8_t expected[] = {
		0, 0, 4, 0x03, 0, 0, 0, 0, 1, 0, 0, 0, 11, // RST_STREAM, ENHANCE_YOUR_CALM
		0, 0, 4, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 4,  // Connection WINDOW_UPDATE
		0, 0, 4, 0x03, 0, 0, 0, 0, 1, 0, 0, 0, 5,  // RST_STREAM, STREAM_CLOSED
		0, 0, 4, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 2,  // Connection WINDOW_UPDATE
	};
	ASSERT_EQ(read(client_sock, output, sizeof(output)), sizeof(expected));
	EXPECT_EQ(memcmp(output, expected, sizeof(expected)), 0);

	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, ContentLengthResetReleasesSlotForNextRequest)
{
	struct http2_settings settings = {};
	settings.max_concurrent_streams = 1;
	auto *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &settings);
	ASSERT_NE(ctx, nullptr);

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), sizeof(preface) - 1);
	WriteClientFrame(0x04, 0, 0, nullptr, 0);
	ASSERT_EQ(http2_ctx_handshake(ctx), 1);

	const uint8_t headers[] = {
		0x83, 0x84, 0x86,     // POST / over HTTP
		0x0f, 0x0d, 0x01, '4' // content-length: 4
	};
	const uint8_t body[] = {1, 2};
	WriteClientFrame(0x01, 0x05, 1, headers, sizeof(headers)); // Missing body.
	WriteClientFrame(0x01, 0x04, 3, headers, sizeof(headers));
	WriteClientFrame(0x00, 0, 3, body, 1);
	WriteClientFrame(0x00, 0x01, 3, body, sizeof(body)); // Short body.
	WriteClientFrame(0x01, 0x05, 5, headers, 3);

	auto *stream = http2_ctx_accept_stream(ctx);
	ASSERT_EQ(http2_stream_get_id(stream), 5);
	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, DataOnIdleStreamFailsProtocol)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t data_payload[] = {0x01};
	WriteServerFrame(0x00, 0, 1, data_payload, sizeof(data_payload));
	EXPECT_EQ(http2_ctx_poll(ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);

	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, RefusedHeadersStillUpdateHpackDecoder)
{
	struct http2_settings server_settings = {};
	server_settings.max_concurrent_streams = 1;
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &server_settings);
	ASSERT_NE(server_ctx, nullptr);

	auto write_client_frame = [this](uint8_t type, uint8_t flags, uint32_t stream_id, const uint8_t *payload, int len) {
		uint8_t frame[256] = {0};
		ASSERT_GE(len, 0);
		ASSERT_LE(len, (int)sizeof(frame) - 9);
		frame[0] = (len >> 16) & 0xff;
		frame[1] = (len >> 8) & 0xff;
		frame[2] = len & 0xff;
		frame[3] = type;
		frame[4] = flags;
		frame[5] = (stream_id >> 24) & 0x7f;
		frame[6] = (stream_id >> 16) & 0xff;
		frame[7] = (stream_id >> 8) & 0xff;
		frame[8] = stream_id & 0xff;
		if (len > 0) {
			memcpy(frame + 9, payload, len);
		}
		ASSERT_EQ(write(client_sock, frame, 9 + len), 9 + len);
	};

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), (ssize_t)sizeof(preface) - 1);
	write_client_frame(0x04, 0, 0, NULL, 0);

	int server_ret = 0;
	for (int i = 0; i < 50; i++) {
		server_ret = http2_ctx_handshake(server_ctx);
		if (server_ret == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(server_ret, 1);

	const uint8_t hold_headers[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86  /* :scheme: http */
	};
	write_client_frame(0x01, 0x05, 1, hold_headers, sizeof(hold_headers));

	struct http2_stream *hold_server_stream = nullptr;
	for (int i = 0; i < 50 && hold_server_stream == nullptr; i++) {
		struct http2_poll_item items[4] = {};
		int count = 0;
		ASSERT_GE(http2_ctx_poll_readable(server_ctx, items, 4, &count), 0);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				hold_server_stream = http2_ctx_accept_stream(server_ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}
	ASSERT_NE(hold_server_stream, nullptr);

	const uint8_t refused_headers[] = {
		0x82,                         /* :method: GET */
		0x84,                         /* :path: / */
		0x86,                         /* :scheme: http */
		0x40,                         /* literal header with incremental indexing, new name */
		0x0c, 'x',  '-', 'h', 'p', 'a', 'c', 'k', '-', 's', 'y', 'n', 'c',
		0x0d, 'd',  'y', 'n', 'a', 'm', 'i', 'c', '-', 'v', 'a', 'l', 'u', 'e'
	};
	write_client_frame(0x01, 0x05, 3, refused_headers, sizeof(refused_headers));

	for (int i = 0; i < 50; i++) {
		int poll_ret = http2_ctx_poll_readable(server_ctx, NULL, 0, NULL);
		ASSERT_TRUE(poll_ret == 0 || poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(poll_ret);
		usleep(1000);
	}
	EXPECT_FALSE(http2_ctx_is_closed(server_ctx));

	http2_stream_close(hold_server_stream);

	const uint8_t accepted_headers[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86, /* :scheme: http */
		0xbe  /* dynamic table index 62: x-hpack-sync: dynamic-value */
	};
	write_client_frame(0x01, 0x05, 5, accepted_headers, sizeof(accepted_headers));

	struct http2_stream *accepted_server_stream = nullptr;
	for (int i = 0; i < 50 && accepted_server_stream == nullptr; i++) {
		struct http2_poll_item items[4] = {};
		int count = 0;
		int poll_ret = http2_ctx_poll_readable(server_ctx, items, 4, &count);
		ASSERT_TRUE(poll_ret == 0 || poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(poll_ret);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				accepted_server_stream = http2_ctx_accept_stream(server_ctx);
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}

	ASSERT_NE(accepted_server_stream, nullptr);
	EXPECT_STREQ(http2_stream_get_header(accepted_server_stream, "x-hpack-sync"), "dynamic-value");
	EXPECT_FALSE(http2_ctx_is_closed(server_ctx));

	http2_stream_close(accepted_server_stream);
	http2_ctx_close(server_ctx);
}

TEST_F(LIBHTTP2, PeerMaxConcurrentStreamsDoesNotOverrideServerInboundLimit)
{
	struct http2_settings server_settings = {};
	server_settings.max_concurrent_streams = 1;
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &server_settings);
	ASSERT_NE(server_ctx, nullptr);

	const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	ASSERT_EQ(write(client_sock, preface, sizeof(preface) - 1), (ssize_t)sizeof(preface) - 1);
	const uint8_t peer_settings[] = {
		0x00, 0x03,             /* SETTINGS_MAX_CONCURRENT_STREAMS */
		0x00, 0x00, 0x00, 0x00, /* zero only limits server-initiated streams */
	};
	WriteClientFrame(0x04, 0, 0, peer_settings, sizeof(peer_settings));

	int server_ret = 0;
	for (int i = 0; i < 50; i++) {
		server_ret = http2_ctx_handshake(server_ctx);
		if (server_ret == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(server_ret, 1);

	const uint8_t request_headers[] = {
		0x82, /* :method: GET */
		0x84, /* :path: / */
		0x86  /* :scheme: http */
	};
	/* Deliberately omit END_STREAM so the first request remains active. */
	WriteClientFrame(0x01, 0x04, 1, request_headers, sizeof(request_headers));
	WriteClientFrame(0x01, 0x04, 3, request_headers, sizeof(request_headers));

	std::vector<struct http2_stream *> accepted_streams;
	for (int i = 0; i < 50; i++) {
		struct http2_poll_item items[4] = {};
		int count = 0;
		int poll_ret = http2_ctx_poll_readable(server_ctx, items, 4, &count);
		ASSERT_TRUE(poll_ret == 0 || poll_ret == HTTP2_ERR_EAGAIN) << http2_error_to_string(poll_ret);
		for (int j = 0; j < count; j++) {
			if (items[j].stream == nullptr && items[j].readable) {
				struct http2_stream *stream = http2_ctx_accept_stream(server_ctx);
				if (stream != nullptr) {
					accepted_streams.push_back(stream);
				}
			}
			if (items[j].stream != nullptr) {
				http2_stream_put(items[j].stream);
			}
		}
		usleep(1000);
	}

	ASSERT_EQ(accepted_streams.size(), 1U);
	EXPECT_EQ(http2_stream_get_id(accepted_streams[0]), 1);
	for (auto *stream : accepted_streams) {
		http2_stream_close(stream);
	}
	http2_ctx_close(server_ctx);
}

TEST_F(LIBHTTP2, PeerMaxConcurrentStreamsLimitsLocallyInitiatedStreams)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);

	const uint8_t peer_settings[] = {
		0x00, 0x03,             /* SETTINGS_MAX_CONCURRENT_STREAMS */
		0x00, 0x00, 0x00, 0x00, /* peer accepts no new client streams */
	};
	WriteServerFrame(0x04, 0, 0, peer_settings, sizeof(peer_settings));
	for (int i = 0; i < 50 && http2_ctx_handshake(client_ctx) != 1; i++) {
		usleep(1000);
	}

	EXPECT_EQ(http2_stream_new(client_ctx), nullptr);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, StreamNewAfterGoawayFails)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);

	const uint8_t goaway_payload[] = {0, 0, 0, 0, 0, 0, 0, 0};
	WriteServerFrame(0x07, 0, 0, goaway_payload, sizeof(goaway_payload));
	http2_ctx_poll(ctx, NULL, 0, NULL);

	struct http2_stream *stream = http2_stream_new(ctx);
	EXPECT_EQ(stream, nullptr);

	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, MultiStream)
{
	const int NUM_STREAMS = 3;

	std::thread server_thread([this, NUM_STREAMS]() {
		struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			poll(&pfd, 1, 10);
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Server handshake failed";

		int streams_completed = 0;
		int max_iterations = 500;
		std::set<struct http2_stream *> processed_streams;
		while (streams_completed < NUM_STREAMS && max_iterations-- > 0) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			poll(&pfd, 1, 100);

			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);

			for (int i = 0; i < count; i++) {
				if (items[i].stream == nullptr && items[i].readable) {
					struct http2_stream *s = http2_ctx_accept_stream(ctx);
				} else if (items[i].stream && items[i].readable) {
					struct http2_stream *stream = items[i].stream;
					uint8_t buf[1024];
					http2_stream_read_body(stream, buf, sizeof(buf));

					if (http2_stream_is_end(stream)) {
						if (processed_streams.find(stream) == processed_streams.end()) {
							char response[256];
							int response_len = snprintf(response, sizeof(response), "Echo from stream %d",
														http2_stream_get_id(stream));
							char content_length[32];
							snprintf(content_length, sizeof(content_length), "%d", response_len);
							struct http2_header_pair headers[] = {{"content-type", "text/plain"},
																  {"content-length", content_length}};
							http2_stream_set_response(stream, 200, headers, 2);
							http2_stream_write_body(stream, (const uint8_t *)response, response_len, 1);
							streams_completed++;
							processed_streams.insert(stream);
						}
					}
				}
			}
			usleep(2000);
		}

		for (auto stream : processed_streams) {
			http2_stream_close(stream);
		}

		http2_ctx_close(ctx);
	});

	std::thread client_thread([this, NUM_STREAMS]() {
		usleep(50000);
		struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 10);
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Client handshake failed";

		struct http2_stream *streams[NUM_STREAMS];
		for (int i = 0; i < NUM_STREAMS; i++) {
			streams[i] = http2_stream_new(ctx);
			ASSERT_NE(streams[i], nullptr);

			char path[64];
			snprintf(path, sizeof(path), "/stream%d", i);
			char body[128];
			int body_len = snprintf(body, sizeof(body), "Request from stream %d", i);
			char content_length[32];
			snprintf(content_length, sizeof(content_length), "%d", body_len);

			struct http2_header_pair headers[] = {
				{"content-type", "text/plain"}, {"content-length", content_length}, {NULL, NULL}};
			http2_stream_set_request(streams[i], "POST", path, NULL, headers);
			http2_stream_write_body(streams[i], (const uint8_t *)body, body_len, 1);
		}

		int streams_completed = 0;
		int max_iterations = 500;
		std::set<int> completed_stream_ids;
		while (streams_completed < NUM_STREAMS && max_iterations-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 100);

			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);

			for (int i = 0; i < count; i++) {
				if (items[i].stream && items[i].readable) {
					struct http2_stream *stream = items[i].stream;
					uint8_t buf[1024];
					http2_stream_read_body(stream, buf, sizeof(buf));
					if (http2_stream_is_end(stream)) {
						int stream_id = http2_stream_get_id(stream);
						if (completed_stream_ids.find(stream_id) == completed_stream_ids.end()) {
							completed_stream_ids.insert(stream_id);
							streams_completed++;
						}
					}
				}
			}
			usleep(2000);
		}

		EXPECT_EQ(streams_completed, NUM_STREAMS);

		for (int i = 0; i < NUM_STREAMS; i++) {
			http2_stream_close(streams[i]);
		}
		http2_ctx_close(ctx);
	});

	server_thread.join();
	client_thread.join();
}

TEST_F(LIBHTTP2, EarlyStreamCreation)
{
	std::thread server_thread([this]() {
		// Server logic
		struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			int poll_ret = poll(&pfd, 1, 10);
			if (poll_ret == 0) {
				continue;
			}
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}

		ASSERT_EQ(ret, 1) << "Server handshake failed";

		// Accept stream
		struct http2_stream *stream = nullptr;
		int max_attempts = 200;
		while (max_attempts-- > 0 && !stream) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			poll(&pfd, 1, 100);
			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);
			for (int i = 0; i < count; i++) {
				if (items[i].stream == nullptr && items[i].readable) {
					stream = http2_ctx_accept_stream(ctx);
					if (stream)
						break;
				}
			}
			usleep(20000);
		}
		ASSERT_NE(stream, nullptr) << "Server failed to accept stream";

		// Verify we received the request
		const char *method = http2_stream_get_method(stream);
		const char *path = http2_stream_get_path(stream);
		EXPECT_STREQ(method, "POST");
		EXPECT_STREQ(path, "/early-test");

		// Read request body (should be empty for GET)
		uint8_t request_body[4096];
		int request_body_len = 0;
		while (!http2_stream_is_end(stream) && request_body_len < (int)sizeof(request_body)) {
			int read_len = http2_stream_read_body(stream, request_body + request_body_len,
												  sizeof(request_body) - request_body_len);
			if (read_len > 0) {
				request_body_len += read_len;
			} else {
				usleep(10000);
			}
		}

		// Send response
		char response[8192];
		int response_len = snprintf(response, sizeof(response), "Echo Response: %.*s", request_body_len, request_body);
		char content_length[32];
		snprintf(content_length, sizeof(content_length), "%d", response_len);
		struct http2_header_pair headers[] = {
			{"content-type", "text/plain"}, {"content-length", content_length}, {NULL, NULL}};
		http2_stream_set_response(stream, 200, headers, 2);
		http2_stream_write_body(stream, (const uint8_t *)response, response_len, 1);
		http2_stream_close(stream);
		http2_ctx_close(ctx);
	});

	std::thread client_thread([this]() {
		usleep(50000); // Wait for server start

		// Create client context
		struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// IMPORTANT: Create stream and send request BEFORE handshake completes
		// This tests that the HEADERS frame is buffered and sent after handshake
		struct http2_stream *stream = http2_stream_new(ctx);
		ASSERT_NE(stream, nullptr);

		// Send request immediately (before handshake)
		struct http2_header_pair headers[] = {{"user-agent", "test-client"}, {NULL, NULL}};
		int ret = http2_stream_set_request(stream, "POST", "/early-test", NULL, headers);
		EXPECT_EQ(ret, 0) << "Failed to set request";
		const char *request_body = "test echo";
		http2_stream_write_body(stream, (const uint8_t *)request_body, strlen(request_body), 1);

		// Now complete handshake
		int handshake_attempts = 200;
		ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 10);
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Client handshake failed";

		// Wait for response
		int max_attempts = 200;
		while (max_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 100);

			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);
			if (http2_stream_get_status(stream) > 0)
				break;

			usleep(20000);
		}

		EXPECT_EQ(http2_stream_get_status(stream), 200);

		// Read response
		uint8_t response_body[4096];
		int response_body_len = 0;
		while (!http2_stream_is_end(stream) && response_body_len < (int)sizeof(response_body)) {
			int read_len = http2_stream_read_body(stream, response_body + response_body_len,
												  sizeof(response_body) - response_body_len);
			if (read_len > 0) {
				response_body_len += read_len;
			} else {
				usleep(10000);
			}
		}

		std::string resp((char *)response_body, response_body_len);
		EXPECT_NE(resp.find("Echo Response"), std::string::npos);
		EXPECT_NE(resp.find("test echo"), std::string::npos);

		http2_stream_close(stream);
		http2_ctx_close(ctx);
	});

	server_thread.join();
	client_thread.join();
}

TEST_F(LIBHTTP2, ServerLoopTerminationOnDisconnect)
{
	std::thread server_thread([this]() {
		struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			int poll_ret = poll(&pfd, 1, 10);
			if (poll_ret == 0) {
				continue;
			}
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Server handshake failed";

		// Accept stream
		struct http2_stream *stream = nullptr;
		int max_attempts = 200;
		while (max_attempts-- > 0 && !stream) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			poll(&pfd, 1, 100);
			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);
			for (int i = 0; i < count; i++) {
				if (items[i].stream == nullptr && items[i].readable) {
					stream = http2_ctx_accept_stream(ctx);
					if (stream)
						break;
				}
			}
			usleep(20000);
		}
		ASSERT_NE(stream, nullptr) << "Server failed to accept stream";

		// Read request body until EOF
		uint8_t buf[1024];
		int loop_count = 0;
		while (loop_count++ < 100) {
			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);

			int data_read = 0;
			for (int i = 0; i < count; i++) {
				if (items[i].stream == stream && items[i].readable) {
					int ret = http2_stream_read_body(stream, buf, sizeof(buf));
					if (ret > 0) {
						data_read = 1;
					} else if (ret == 0) {
						// EOF received
						data_read = 1;
					}
				}
				if (items[i].stream) {
					http2_stream_put(items[i].stream);
				}
			}

			if (!data_read && http2_stream_is_end(stream)) {
				// If we are here, it means poll returned 0 items (or stream not readable),
				// which is correct behavior after EOF is consumed.
				// If the bug exists, poll would keep returning readable stream, and we would keep reading 0 bytes.
				break;
			}

			usleep(10000);
		}

		EXPECT_LT(loop_count, 100) << "Server loop did not terminate (infinite loop detected)";

		http2_ctx_close(ctx);
	});

	std::thread client_thread([this]() {
		usleep(50000);
		struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 10);
			ret = http2_ctx_handshake(ctx);
			if (ret != 0) {
				break;
			}
		}
		ASSERT_EQ(ret, 1);

		struct http2_stream *stream = http2_stream_new(ctx);
		ASSERT_NE(stream, nullptr);

		struct http2_header_pair headers[] = {{"content-type", "text/plain"}, {NULL, NULL}};
		ASSERT_EQ(http2_stream_set_request(stream, "POST", "/test", NULL, headers), 0);
		ASSERT_EQ(http2_stream_write_body(stream, (const uint8_t *)"test", 4, 1), 4);
		http2_ctx_disconnect(ctx);
		ASSERT_EQ(shutdown(client_sock, SHUT_WR), 0);
		http2_stream_close(stream);
		http2_ctx_close(ctx);
	});

	server_thread.join();
	client_thread.join();
}

TEST_F(LIBHTTP2, StreamClose)
{
	std::thread server_thread([this]() {
		struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			int poll_ret = poll(&pfd, 1, 10);
			if (poll_ret == 0) {
				continue;
			}
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Server handshake failed";

		// Accept stream
		struct http2_stream *stream = nullptr;
		int max_attempts = 200;
		while (max_attempts-- > 0 && !stream) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			poll(&pfd, 1, 100);
			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);
			for (int i = 0; i < count; i++) {
				if (items[i].stream == nullptr && items[i].readable) {
					stream = http2_ctx_accept_stream(ctx);
					if (stream)
						break;
				}
			}
			usleep(20000);
		}
		ASSERT_NE(stream, nullptr) << "Server failed to accept stream";

		// Read request and send response
		uint8_t buf[1024];
		http2_stream_read_body(stream, buf, sizeof(buf));
		http2_stream_set_response(stream, 200, NULL, 0);
		http2_stream_write_body(stream, (const uint8_t *)"OK", 2, 1);

		http2_stream_close(stream);
		http2_ctx_close(ctx);
	});

	std::thread client_thread([this]() {
		usleep(50000);
		struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		int handshake_attempts = 200;
		int ret = 0;
		while (handshake_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 10);
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Client handshake failed";

		// Create stream
		struct http2_stream *stream = http2_stream_new(ctx);
		ASSERT_NE(stream, nullptr);

		// Send request
		http2_stream_set_request(stream, "GET", "/test", NULL, NULL);
		http2_stream_write_body(stream, NULL, 0, 1);

		// Wait for response
		int max_attempts = 200;
		while (max_attempts-- > 0) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 100);
			struct http2_poll_item items[10];
			int count = 0;
			http2_ctx_poll(ctx, items, 10, &count);
			if (http2_stream_get_status(stream) > 0)
				break;
			usleep(20000);
		}

		// Close the stream explicitly
		http2_stream_get(stream); // Keep reference for reading after close
		http2_stream_close(stream);

		// Verify stream is marked as closed (should still be able to read)
		// After close, the stream should still be readable until all data is consumed
		EXPECT_FALSE(http2_stream_is_end(stream)); // Should not be end yet since we haven't read response

		// Read response (should still work after close)
		uint8_t buf[1024];
		int read_len = http2_stream_read_body(stream, buf, sizeof(buf));
		EXPECT_GE(read_len, 0); // Should be able to read

		// After reading all data, stream should be end
		while (!http2_stream_is_end(stream)) {
			read_len = http2_stream_read_body(stream, buf, sizeof(buf));
			if (read_len <= 0) {
				break;
			}
		}
		EXPECT_TRUE(http2_stream_is_end(stream)); // Should be end after reading all data

		http2_stream_put(stream);
		http2_ctx_put(ctx);
	});

	server_thread.join();
	client_thread.join();
}

TEST_F(LIBHTTP2, ReferenceCountingNormal)
{
	// Test normal reference counting: ctx normal, stream released by business
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	// Create a stream (already has refcount = 1)
	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	// Close context (should not free stream because business still holds reference)
	http2_ctx_close(ctx);

	// Business releases reference
	http2_stream_close(stream);

	// Now stream should be freed
	// We can't directly check, but no crash should occur
}

TEST_F(LIBHTTP2, ReferenceCountingContextError)
{
	// Test reference counting when ctx has error but stream is still referenced by business
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	ASSERT_NE(ctx, nullptr);

	// Create a stream
	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	// Simulate context error by closing the socket (connection broken)
	close(client_sock);
	client_sock = -1;

	// Close context (should handle error gracefully)
	http2_ctx_close(ctx);

	// Business still holds reference, should be able to release it
	http2_stream_close(stream);

	// No crash should occur
}

TEST_F(LIBHTTP2, StressTest)
{
	const int NUM_STREAMS = 1024;
	std::atomic<int> server_processed(0);
	std::atomic<int> client_completed(0);
	std::atomic<bool> test_completed(false);

	std::thread server_thread([this, NUM_STREAMS, &server_processed, &test_completed]() {
		struct http2_ctx *ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		auto start_time = std::chrono::steady_clock::now();
		int ret = 0;
		while (std::chrono::steady_clock::now() - start_time < std::chrono::seconds(5)) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			int poll_ret = poll(&pfd, 1, 10);
			if (poll_ret == 0) {
				continue;
			}
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Server handshake failed";

		std::vector<struct http2_stream *> streams;
		start_time = std::chrono::steady_clock::now();
		while (!test_completed && std::chrono::steady_clock::now() - start_time < std::chrono::seconds(30)) {
			struct pollfd pfd = {server_sock, POLLIN, 0};
			poll(&pfd, 1, 10);

			struct http2_poll_item items[64];
			int count = 0;
			http2_ctx_poll(ctx, items, 64, &count);

			for (int i = 0; i < count; i++) {
				if (items[i].stream == nullptr && items[i].readable) {
					struct http2_stream *stream = http2_ctx_accept_stream(ctx);
					if (stream) {
						streams.push_back(stream);
					}
				} else if (items[i].stream && items[i].readable) {
					struct http2_stream *stream = items[i].stream;
					uint8_t buf[1024];
					while (http2_stream_read_body(stream, buf, sizeof(buf)) > 0)
						;

					if (http2_stream_is_end(stream)) {
						char response[256];
						int response_len = snprintf(response, sizeof(response), "Echo %d", http2_stream_get_id(stream));
						char content_length[32];
						snprintf(content_length, sizeof(content_length), "%d", response_len);
						struct http2_header_pair headers[] = {{"content-type", "text/plain"},
															  {"content-length", content_length}};
						http2_stream_set_response(stream, 200, headers, 2);
						http2_stream_write_body(stream, (const uint8_t *)response, response_len, 1);
						server_processed++;
					}
				}
				if (items[i].stream) {
					http2_stream_put(items[i].stream);
				}
			}
		}

		for (auto stream : streams) {
			http2_stream_close(stream);
		}
		http2_ctx_close(ctx);
	});

	std::thread client_thread([this, NUM_STREAMS, &client_completed, &test_completed]() {
		usleep(50000);
		struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
		ASSERT_NE(ctx, nullptr);

		// Handshake
		auto start_time = std::chrono::steady_clock::now();
		int ret = 0;
		while (std::chrono::steady_clock::now() - start_time < std::chrono::seconds(5)) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, 10);
			ret = http2_ctx_handshake(ctx);
			if (ret == 1)
				break;
			if (ret < 0)
				break;
		}
		ASSERT_EQ(ret, 1) << "Client handshake failed";

		std::vector<struct http2_stream *> streams;
		streams.reserve(NUM_STREAMS);
		std::set<int> completed_ids;

		auto process_events = [&](int timeout_ms) {
			struct pollfd pfd = {client_sock, POLLIN, 0};
			poll(&pfd, 1, timeout_ms);

			struct http2_poll_item items[64];
			int count = 0;
			http2_ctx_poll(ctx, items, 64, &count);

			for (int i = 0; i < count; i++) {
				if (items[i].stream && items[i].readable) {
					struct http2_stream *stream = items[i].stream;
					uint8_t buf[1024];
					while (http2_stream_read_body(stream, buf, sizeof(buf)) > 0)
						;

					if (http2_stream_is_end(stream)) {
						int id = http2_stream_get_id(stream);
						if (completed_ids.find(id) == completed_ids.end()) {
							completed_ids.insert(id);
							client_completed++;
						}
					}
				}
				if (items[i].stream) {
					http2_stream_put(items[i].stream);
				}
			}
		};

		for (int i = 0; i < NUM_STREAMS; i++) {
			struct http2_stream *stream = http2_stream_new(ctx);
			if (stream) {
				streams.push_back(stream);
				char path[64];
				snprintf(path, sizeof(path), "/stream%d", i);
				char body[64];
				int body_len = snprintf(body, sizeof(body), "Req %d", i);

				struct http2_header_pair headers[] = {{"content-type", "text/plain"}, {NULL, NULL}};
				http2_stream_set_request(stream, "POST", path, NULL, headers);
				http2_stream_write_body(stream, (const uint8_t *)body, body_len, 1);
			}

			// Process events periodically to prevent deadlock/buffer overflow
			if (i % 10 == 0) {
				process_events(0);
			}
		}
		ASSERT_EQ(streams.size(), NUM_STREAMS);

		start_time = std::chrono::steady_clock::now();
		while (client_completed < NUM_STREAMS &&
			   std::chrono::steady_clock::now() - start_time < std::chrono::seconds(30)) {
			process_events(10);
		}

		EXPECT_EQ(client_completed, NUM_STREAMS);

		for (auto stream : streams) {
			http2_stream_close(stream);
		}
		http2_ctx_close(ctx);
		test_completed = true;
	});

	server_thread.join();
	client_thread.join();
}

TEST_F(LIBHTTP2, AbortedResponsesAreReadErrors)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, nullptr);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);
	struct http2_stream *reset = http2_stream_new(ctx);
	struct http2_stream *truncated = http2_stream_new(ctx);
	struct http2_stream *complete = http2_stream_new(ctx);
	ASSERT_NE(reset, nullptr);
	ASSERT_NE(truncated, nullptr);
	ASSERT_NE(complete, nullptr);

	const uint8_t headers[] = {0x88}; // :status 200
	const uint8_t body[] = {1, 2};
	for (int id : {1, 3, 5}) {
		WriteServerFrame(0x01, 0x04, id, headers, sizeof(headers));
		WriteServerFrame(0x00, id == 5 ? 0x01 : 0, id, body, sizeof(body));
	}
	EXPECT_EQ(http2_ctx_poll(ctx, nullptr, 0, nullptr), HTTP2_ERR_EAGAIN);
	uint8_t buf[2];
	ASSERT_EQ(http2_stream_read_body(reset, buf, 1), 1);
	ASSERT_EQ(http2_stream_read_body(truncated, buf, 1), 1);
	const uint8_t rst[] = {0, 0, 0, 8};
	WriteServerFrame(0x03, 0, 1, rst, sizeof(rst));
	ASSERT_EQ(shutdown(server_sock, SHUT_WR), 0);
	EXPECT_EQ(http2_ctx_poll(ctx, nullptr, 0, nullptr), HTTP2_ERR_EOF);

	EXPECT_EQ(http2_stream_read_body(reset, buf, sizeof(buf)), -1);
	EXPECT_EQ(errno, ECONNRESET);
	EXPECT_EQ(http2_stream_read_body(truncated, buf, sizeof(buf)), -1);
	EXPECT_EQ(errno, EPIPE);
	EXPECT_EQ(http2_stream_read_body(complete, buf, sizeof(buf)), 2);
	EXPECT_EQ(memcmp(buf, body, sizeof(body)), 0);
	EXPECT_EQ(http2_stream_read_body(complete, buf, sizeof(buf)), 0);
	http2_stream_close(reset);
	http2_stream_close(truncated);
	http2_stream_close(complete);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, TrailersPreserveFinalHeadersAfterInformationalResponse)
{
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, nullptr);
	ASSERT_NE(ctx, nullptr);
	StartClientWithServerSettings(ctx);
	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);

	const uint8_t info[] = {0x08, 0x03, '1', '0', '3'};
	WriteServerFrame(0x01, 0x04, 1, info, sizeof(info));
	EXPECT_EQ(http2_ctx_poll(ctx, nullptr, 0, nullptr), HTTP2_ERR_EAGAIN);
	EXPECT_EQ(http2_stream_get_status(stream), -1);

	const uint8_t final_headers[] = {0x8d, 0x0f, 0x0d, 0x01, '2', 0x0f, 0x0b, 0x02, 'b', 'r'}; // 404, length 2, br.
	const uint8_t body[] = {1, 2};
	const uint8_t trailers[] = {0x00, 0x01, 'x', 0x01, 'v'};
	WriteServerFrame(0x01, 0x04, 1, final_headers, sizeof(final_headers));
	WriteServerFrame(0x00, 0, 1, body, 1);
	EXPECT_EQ(http2_ctx_poll(ctx, nullptr, 0, nullptr), HTTP2_ERR_EAGAIN);
	WriteServerFrame(0x00, 0, 1, body + 1, 1);
	WriteServerFrame(0x01, 0x01, 1, trailers, 2);
	WriteServerFrame(0x09, 0x04, 1, trailers + 2, sizeof(trailers) - 2);
	EXPECT_EQ(http2_ctx_poll(ctx, nullptr, 0, nullptr), HTTP2_ERR_EAGAIN);

	EXPECT_EQ(http2_stream_get_status(stream), 404);
	EXPECT_STREQ(http2_stream_get_header(stream, "content-length"), "2");
	EXPECT_STREQ(http2_stream_get_header(stream, "content-encoding"), "br");
	EXPECT_EQ(http2_stream_get_header(stream, "x"), nullptr);
	uint8_t buf[2];
	EXPECT_EQ(http2_stream_read_body(stream, buf, sizeof(buf)), 2);
	EXPECT_EQ(memcmp(buf, body, sizeof(body)), 0);
	EXPECT_EQ(http2_stream_read_body(stream, buf, sizeof(buf)), 0);
	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, PendingWriteRetriesKeepTheOriginalRange)
{
	struct WriteState {
		std::vector<uint8_t> retry;
		std::vector<uint8_t> actual;
		int waits = 4;
		bool partial = true;
	} state;
	auto write = [](void *private_data, const uint8_t *data, int len) -> int {
		auto &state = *static_cast<WriteState *>(private_data);
		if (!state.retry.empty()) {
			EXPECT_EQ(std::vector<uint8_t>(data, data + len), state.retry);
		}
		if (state.waits-- > 0) {
			state.retry.assign(data, data + len);
			errno = EAGAIN;
			return -1;
		}
		int written = state.partial ? len / 2 : len;
		state.partial = false;
		state.actual.insert(state.actual.end(), data, data + written);
		state.retry.clear();
		return written;
	};
	auto read = [](void *, uint8_t *, int) -> int {
		errno = EAGAIN;
		return -1;
	};
	struct http2_ctx *ctx = http2_ctx_client_new("test-client", read, write, &state, nullptr);
	ASSERT_NE(ctx, nullptr);
	struct http2_stream *stream = http2_stream_new(ctx);
	ASSERT_NE(stream, nullptr);
	ASSERT_EQ(http2_stream_set_request(stream, "GET", "/", nullptr, nullptr), 0);
	for (int i = 0; i < 8 && http2_ctx_want_write(ctx); i++) {
		http2_ctx_poll(ctx, nullptr, 0, nullptr);
	}
	EXPECT_FALSE(http2_ctx_want_write(ctx));
	WriteState baseline;
	baseline.waits = 0;
	baseline.partial = false;
	struct http2_ctx *baseline_ctx = http2_ctx_client_new("test-client", read, write, &baseline, nullptr);
	ASSERT_NE(baseline_ctx, nullptr);
	struct http2_stream *baseline_stream = http2_stream_new(baseline_ctx);
	ASSERT_NE(baseline_stream, nullptr);
	ASSERT_EQ(http2_stream_set_request(baseline_stream, "GET", "/", nullptr, nullptr), 0);
	EXPECT_EQ(state.actual, baseline.actual);

	http2_stream_close(baseline_stream);
	http2_ctx_close(baseline_ctx);
	http2_stream_close(stream);
	http2_ctx_close(ctx);
}

TEST_F(LIBHTTP2, PendingSendPerStreamLimitRejectsZeroWindowOverflow)
{
	struct http2_settings server_settings = {};
	server_settings.max_pending_send_bytes = 1024;
	server_settings.max_conn_pending_send_bytes = 8192;

	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &server_settings);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	/* Client advertises INITIAL_WINDOW_SIZE = 0 */
	const uint8_t settings_frame[15] = {0, 0, 6, 0x04, 0, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
	ASSERT_EQ(write(client_sock, settings_frame, sizeof(settings_frame)), (ssize_t)sizeof(settings_frame));
	http2_ctx_poll(server_ctx, NULL, 0, NULL);

	struct http2_stream *client_stream = http2_stream_new(client_ctx);
	ASSERT_NE(client_stream, nullptr);
	ASSERT_EQ(http2_stream_set_request(client_stream, "GET", "/dns-query", NULL, NULL), 0);
	ASSERT_EQ(http2_stream_write_body(client_stream, NULL, 0, 1), 0);
	http2_ctx_poll(client_ctx, NULL, 0, NULL);

	struct http2_stream *stream = nullptr;
	for (int i = 0; i < 20 && stream == nullptr; i++) {
		http2_ctx_poll(server_ctx, NULL, 0, NULL);
		stream = http2_ctx_accept_stream(server_ctx);
		usleep(1000);
	}
	ASSERT_NE(stream, nullptr);
	ASSERT_EQ(http2_stream_set_response(stream, 200, NULL, 0), 0);

	std::vector<uint8_t> chunk1(512, 0x41);
	std::vector<uint8_t> chunk2(1024, 0x42);
	EXPECT_EQ(http2_stream_write_body(stream, chunk1.data(), chunk1.size(), 0), 512);
	errno = 0;
	EXPECT_EQ(http2_stream_write_body(stream, chunk2.data(), chunk2.size(), 1), -1);
	EXPECT_EQ(errno, ENOBUFS);

	http2_stream_close(stream);
	http2_stream_close(client_stream);
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, PendingSendConnectionLimitRejectsAcrossStreams)
{
	struct http2_settings server_settings = {};
	server_settings.max_pending_send_bytes = 2048;
	server_settings.max_conn_pending_send_bytes = 3072;

	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &server_settings);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	const uint8_t settings_frame[15] = {0, 0, 6, 0x04, 0, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
	ASSERT_EQ(write(client_sock, settings_frame, sizeof(settings_frame)), (ssize_t)sizeof(settings_frame));
	http2_ctx_poll(server_ctx, NULL, 0, NULL);

	std::vector<struct http2_stream *> client_streams;
	auto open_stream = [&]() -> struct http2_stream * {
		struct http2_stream *cs = http2_stream_new(client_ctx);
		if (!cs) {
			return nullptr;
		}
		client_streams.push_back(cs);
		if (http2_stream_set_request(cs, "GET", "/dns-query", NULL, NULL) != 0 ||
			http2_stream_write_body(cs, NULL, 0, 1) != 0) {
			return nullptr;
		}
		http2_ctx_poll(client_ctx, NULL, 0, NULL);
		for (int i = 0; i < 20; i++) {
			http2_ctx_poll(server_ctx, NULL, 0, NULL);
			struct http2_stream *s = http2_ctx_accept_stream(server_ctx);
			if (s != nullptr) {
				return s;
			}
			usleep(1000);
		}
		return nullptr;
	};

	struct http2_stream *s1 = open_stream();
	struct http2_stream *s3 = open_stream();
	struct http2_stream *s5 = open_stream();
	ASSERT_NE(s1, nullptr);
	ASSERT_NE(s3, nullptr);
	ASSERT_NE(s5, nullptr);

	std::vector<uint8_t> body1500(1500, 0x55);
	std::vector<uint8_t> body500(500, 0x66);
	ASSERT_EQ(http2_stream_set_response(s1, 200, NULL, 0), 0);
	ASSERT_EQ(http2_stream_set_response(s3, 200, NULL, 0), 0);
	ASSERT_EQ(http2_stream_set_response(s5, 200, NULL, 0), 0);

	EXPECT_EQ(http2_stream_write_body(s1, body1500.data(), body1500.size(), 1), 1500);
	EXPECT_EQ(http2_stream_write_body(s3, body1500.data(), body1500.size(), 1), 1500);
	errno = 0;
	EXPECT_EQ(http2_stream_write_body(s5, body500.data(), body500.size(), 1), -1);
	EXPECT_EQ(errno, ENOBUFS);

	http2_stream_close(s1);
	http2_stream_close(s3);
	http2_stream_close(s5);
	for (auto cs : client_streams) {
		http2_stream_close(cs);
	}
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, PendingSendStallTimeoutCleansCloseAfterSendStream)
{
	struct http2_settings server_settings = {};
	server_settings.pending_send_timeout_sec = 1;

	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &server_settings);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	const uint8_t settings_frame[15] = {0, 0, 6, 0x04, 0, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
	ASSERT_EQ(write(client_sock, settings_frame, sizeof(settings_frame)), (ssize_t)sizeof(settings_frame));
	http2_ctx_poll(server_ctx, NULL, 0, NULL);

	struct http2_stream *client_stream = http2_stream_new(client_ctx);
	ASSERT_NE(client_stream, nullptr);
	ASSERT_EQ(http2_stream_set_request(client_stream, "GET", "/dns-query", NULL, NULL), 0);
	ASSERT_EQ(http2_stream_write_body(client_stream, NULL, 0, 1), 0);
	http2_ctx_poll(client_ctx, NULL, 0, NULL);

	struct http2_stream *stream = nullptr;
	for (int i = 0; i < 20 && stream == nullptr; i++) {
		http2_ctx_poll(server_ctx, NULL, 0, NULL);
		stream = http2_ctx_accept_stream(server_ctx);
		usleep(1000);
	}
	ASSERT_NE(stream, nullptr);
	ASSERT_EQ(http2_stream_set_response(stream, 200, NULL, 0), 0);

	const uint8_t payload[64] = {0x11};
	ASSERT_EQ(http2_stream_write_body(stream, payload, sizeof(payload), 1), (int)sizeof(payload));
	/* Stream stays queued in close_after_send because client window is 0 */
	http2_stream_close(stream);

	/* Drain any already-queued SETTINGS/HEADERS frames from server */
	uint8_t drain[512];
	struct pollfd pfd = {client_sock, POLLIN, 0};
	while (poll(&pfd, 1, 10) > 0) {
		if (read(client_sock, drain, sizeof(drain)) <= 0) {
			break;
		}
	}

	/* Wait past 1s stall timeout, then send a SETTINGS ACK and poll server */
	usleep(1100 * 1000);
	uint8_t settings_ack[9] = {0, 0, 0, 0x04, 0x01, 0, 0, 0, 0};
	ASSERT_EQ(write(client_sock, settings_ack, sizeof(settings_ack)), 9);
	http2_ctx_poll(server_ctx, NULL, 0, NULL);

	/* Server should have sent RST_STREAM (type 0x03) for stream 1 */
	bool saw_rst_stream = false;
	for (int attempt = 0; attempt < 10 && !saw_rst_stream; attempt++) {
		if (poll(&pfd, 1, 20) <= 0) {
			break;
		}
		ssize_t n = read(client_sock, drain, sizeof(drain));
		if (n <= 0) {
			break;
		}
		for (ssize_t off = 0; off + 9 <= n;) {
			int flen = (drain[off] << 16) | (drain[off + 1] << 8) | drain[off + 2];
			uint8_t ftype = drain[off + 3];
			uint32_t sid = ((uint32_t)(drain[off + 5] & 0x7f) << 24) | ((uint32_t)drain[off + 6] << 16) |
						   ((uint32_t)drain[off + 7] << 8) | (uint32_t)drain[off + 8];
			if (ftype == 0x03 && sid == 1) {
				saw_rst_stream = true;
				break;
			}
			off += 9 + flen;
		}
	}
	EXPECT_TRUE(saw_rst_stream);

	http2_stream_close(client_stream);
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, HpackDecodesLarge5BitHuffmanQuickly)
{
	struct hpack_context dec;
	hpack_init_context(&dec);

	/* Literal without indexing, new name ("x"), Huffman-encoded 32KB of 0x00 (5-bit '0' = 00000) */
	const size_t huff_len = 32768;
	std::vector<uint8_t> block;
	block.reserve(16 + huff_len);
	block.push_back(0x00); /* literal without indexing, new name */
	block.push_back(0x01); /* name len = 1 */
	block.push_back('x');
	/* Value length = 32768 with H=1 (0x80 | 127 = 0xff, then 32768 - 127 = 32641) */
	block.push_back(0xff);
	uint32_t rem = (uint32_t)(huff_len - 127);
	while (rem >= 128) {
		block.push_back((uint8_t)((rem & 0x7f) | 0x80));
		rem >>= 7;
	}
	block.push_back((uint8_t)rem);
	block.insert(block.end(), huff_len, 0x00);

	size_t decoded_len = 0;
	auto on_hdr = [](void *arg, const char *name, const char *value) -> int {
		if (strcmp(name, "x") == 0) {
			*static_cast<size_t *>(arg) = strlen(value);
		}
		return 0;
	};

	/* 32768 * 8 = 262144 bits: 52428 '0's + 4 trailing '0' bits -> invalid EOS padding */
	auto t0 = std::chrono::steady_clock::now();
	int ret = hpack_decode_headers(&dec, block.data(), (int)block.size(), on_hdr, &decoded_len);
	auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

	EXPECT_EQ(ret, -1);
	EXPECT_LT(elapsed_ms, 50);

	/* Set last 4 bits to EOS prefix (0x0f) so it's valid 5-bit Huffman */
	block.back() = 0x0f;
	decoded_len = 0;
	t0 = std::chrono::steady_clock::now();
	ret = hpack_decode_headers(&dec, block.data(), (int)block.size(), on_hdr, &decoded_len);
	elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

	EXPECT_GE(ret, 0);
	EXPECT_EQ(decoded_len, 52428U);
	EXPECT_LT(elapsed_ms, 50);

	hpack_free_context(&dec);
}

TEST_F(LIBHTTP2, RefusedStreamFloodTriggersGoaway)
{
	struct http2_settings server_settings = {};
	server_settings.max_concurrent_streams = 1;

	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, &server_settings);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	/* Open 1 active stream (reaches max_concurrent_streams = 1) */
	struct http2_stream *s1 = http2_stream_new(client_ctx);
	ASSERT_NE(s1, nullptr);
	ASSERT_EQ(http2_stream_set_request(s1, "GET", "/dns-query", NULL, NULL), 0);
	ASSERT_EQ(http2_stream_write_body(s1, NULL, 0, 1), 0);
	http2_ctx_poll(client_ctx, NULL, 0, NULL);

	struct http2_stream *accepted = nullptr;
	for (int i = 0; i < 20 && accepted == nullptr; i++) {
		http2_ctx_poll(server_ctx, NULL, 0, NULL);
		accepted = http2_ctx_accept_stream(server_ctx);
		usleep(1000);
	}
	ASSERT_NE(accepted, nullptr);

	/* Send 65 raw HEADERS frames on new odd streams: first 64 refused, 65th triggers GOAWAY */
	const uint8_t req_hdr[] = {0x82, 0x84, 0x87, 0x01, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'};
	int poll_ret = 0;
	for (int i = 0; i < 65; i++) {
		uint32_t sid = (uint32_t)(3 + i * 2);
		uint8_t frame[64] = {0};
		frame[2] = sizeof(req_hdr);
		frame[3] = 0x01; /* HEADERS */
		frame[4] = 0x05; /* END_STREAM | END_HEADERS */
		frame[5] = (sid >> 24) & 0x7f;
		frame[6] = (sid >> 16) & 0xff;
		frame[7] = (sid >> 8) & 0xff;
		frame[8] = sid & 0xff;
		memcpy(frame + 9, req_hdr, sizeof(req_hdr));
		ASSERT_EQ(write(client_sock, frame, 9 + sizeof(req_hdr)), (ssize_t)(9 + sizeof(req_hdr)));
		poll_ret = http2_ctx_poll(server_ctx, NULL, 0, NULL);
		if (poll_ret == HTTP2_ERR_PROTOCOL) {
			EXPECT_EQ(i, 64);
			break;
		}
		ASSERT_TRUE(poll_ret >= 0 || poll_ret == HTTP2_ERR_EAGAIN);
	}
	EXPECT_EQ(poll_ret, HTTP2_ERR_PROTOCOL);

	http2_stream_close(accepted);
	http2_stream_close(s1);
	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, HeaderCountLimitRejectsIndexedHeaderFlood)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	/* 300 1-byte static-table indexed entries (0x82 = :method: GET) > HTTP2_MAX_HEADER_COUNT (256) */
	std::vector<uint8_t> frame(9 + 300, 0x82);
	frame[0] = (300 >> 16) & 0xff;
	frame[1] = (300 >> 8) & 0xff;
	frame[2] = 300 & 0xff;
	frame[3] = 0x01; /* HEADERS */
	frame[4] = 0x05; /* END_STREAM | END_HEADERS */
	frame[5] = 0;
	frame[6] = 0;
	frame[7] = 0;
	frame[8] = 1;
	ASSERT_EQ(write(client_sock, frame.data(), frame.size()), (ssize_t)frame.size());

	EXPECT_EQ(http2_ctx_poll(server_ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);

	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, HeaderListSizeLimitRejectsOversizedDecodedHeaders)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	/* Construct a 44KB Huffman-encoded literal header (decodes to ~70KB > 65536) split into 16KB frames */
	const size_t huff_len = 44000;
	std::vector<uint8_t> block;
	block.reserve(16 + huff_len);
	block.push_back(0x00); /* literal without indexing, new name */
	block.push_back(0x01);
	block.push_back('x');
	block.push_back(0xff);
	uint32_t rem = (uint32_t)(huff_len - 127);
	while (rem >= 128) {
		block.push_back((uint8_t)((rem & 0x7f) | 0x80));
		rem >>= 7;
	}
	block.push_back((uint8_t)rem);
	block.insert(block.end(), huff_len - 1, 0x00);
	block.push_back(0x0f); /* valid 5-bit Huffman EOS padding */

	size_t off = 0;
	bool first = true;
	while (off < block.size()) {
		size_t chunk = block.size() - off;
		if (chunk > 16384) {
			chunk = 16384;
		}
		bool last = (off + chunk == block.size());
		uint8_t hdr[9] = {0};
		hdr[0] = (chunk >> 16) & 0xff;
		hdr[1] = (chunk >> 8) & 0xff;
		hdr[2] = chunk & 0xff;
		hdr[3] = first ? 0x01 : 0x09; /* HEADERS then CONTINUATION */
		hdr[4] = (first ? 0x01 : 0x00) | (last ? 0x04 : 0x00);
		hdr[8] = 1;
		ASSERT_EQ(write(client_sock, hdr, 9), 9);
		ASSERT_EQ(write(client_sock, block.data() + off, chunk), (ssize_t)chunk);
		off += chunk;
		first = false;
	}

	int poll_ret = 0;
	for (int i = 0; i < 10; i++) {
		poll_ret = http2_ctx_poll(server_ctx, NULL, 0, NULL);
		if (poll_ret == HTTP2_ERR_PROTOCOL) {
			break;
		}
		usleep(1000);
	}
	EXPECT_EQ(poll_ret, HTTP2_ERR_PROTOCOL);

	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, SettingsFloodTriggersGoaway)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	/* Handshake consumed 1 SETTINGS frame; 32nd additional SETTINGS within 1s exceeds HTTP2_MAX_SETTINGS_PER_SEC (32) */
	const uint8_t settings_frame[15] = {0, 0, 6, 0x04, 0, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xff};
	int poll_ret = 0;
	for (int i = 0; i < 40; i++) {
		ASSERT_EQ(write(client_sock, settings_frame, sizeof(settings_frame)), (ssize_t)sizeof(settings_frame));
		poll_ret = http2_ctx_poll(server_ctx, NULL, 0, NULL);
		if (poll_ret == HTTP2_ERR_PROTOCOL) {
			break;
		}
		ASSERT_TRUE(poll_ret >= 0 || poll_ret == HTTP2_ERR_EAGAIN);
	}
	EXPECT_EQ(poll_ret, HTTP2_ERR_PROTOCOL);

	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}

TEST_F(LIBHTTP2, OversizedSettingsFrameTriggersGoaway)
{
	struct http2_ctx *client_ctx = http2_ctx_client_new("test-client", bio_read, bio_write, &client_sock, NULL);
	struct http2_ctx *server_ctx = http2_ctx_server_new("test-server", bio_read, bio_write, &server_sock, NULL);
	ASSERT_NE(client_ctx, nullptr);
	ASSERT_NE(server_ctx, nullptr);

	for (int i = 0; i < 20; i++) {
		int cr = http2_ctx_handshake(client_ctx);
		int sr = http2_ctx_handshake(server_ctx);
		if (cr == 1 && sr == 1) {
			break;
		}
		usleep(1000);
	}
	ASSERT_EQ(http2_ctx_handshake(client_ctx), 1);
	ASSERT_EQ(http2_ctx_handshake(server_ctx), 1);

	/* 33 entries * 6 bytes = 198 bytes > HTTP2_MAX_SETTINGS_ENTRIES * 6 */
	const int payload_len = 33 * 6;
	std::vector<uint8_t> frame(9 + payload_len, 0);
	frame[1] = (payload_len >> 8) & 0xff;
	frame[2] = payload_len & 0xff;
	frame[3] = 0x04; /* SETTINGS */
	for (int i = 0; i < 33; i++) {
		frame[9 + i * 6 + 1] = 0x04; /* INITIAL_WINDOW_SIZE */
	}
	ASSERT_EQ(write(client_sock, frame.data(), frame.size()), (ssize_t)frame.size());

	EXPECT_EQ(http2_ctx_poll(server_ctx, NULL, 0, NULL), HTTP2_ERR_PROTOCOL);

	http2_ctx_close(server_ctx);
	http2_ctx_close(client_ctx);
}
