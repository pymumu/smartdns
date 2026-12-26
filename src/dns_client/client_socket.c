/*************************************************************************
 *
 * Copyright (C) 2018-2025 Ruilin Peng (Nick) <pymumu@gmail.com>.
 *
 * smartdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * smartdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "client_socket.h"
#include "client_http3.h"
#include "client_https.h"
#include "client_mdns.h"
#include "client_quic.h"
#include "client_tcp.h"
#include "client_tls.h"
#include "client_udp.h"
#include "conn_stream.h"
#include "smartdns/http2.h"

#include <openssl/ssl.h>
#include <sys/epoll.h>

int _dns_client_create_socket(struct dns_server_info *server_info)
{
	int ret = -1;
	pthread_mutex_lock(&server_info->lock);

	if (server_info->fd > 0) {
		pthread_mutex_unlock(&server_info->lock);
		return -1;
	}

	time(&server_info->last_send);
	time(&server_info->last_recv);

	if (server_info->type == DNS_SERVER_UDP) {
		ret = _dns_client_create_socket_udp(server_info);
	} else if (server_info->type == DNS_SERVER_MDNS) {
		ret = _dns_client_create_socket_udp_mdns(server_info);
	} else if (server_info->type == DNS_SERVER_TCP) {
		ret = _dns_client_create_socket_tcp(server_info);
	} else if (server_info->type == DNS_SERVER_TLS) {
		struct client_dns_server_flag_tls *flag_tls = NULL;
		flag_tls = &server_info->flags.tls;
		ret = _dns_client_create_socket_tls(server_info, flag_tls->hostname, flag_tls->alpn);
	} else if (server_info->type == DNS_SERVER_QUIC) {
		struct client_dns_server_flag_tls *flag_tls = NULL;
		const char *alpn = "doq";
		flag_tls = &server_info->flags.tls;
		if (flag_tls->alpn[0] != 0) {
			alpn = flag_tls->alpn;
		}
		ret = _dns_client_create_socket_quic(server_info, flag_tls->hostname, alpn);
	} else if (server_info->type == DNS_SERVER_HTTPS) {
		struct client_dns_server_flag_https *flag_https = NULL;
		const char *alpn = "h2,http/1.1";
		flag_https = &server_info->flags.https;
		if (flag_https->alpn[0] != 0) {
			alpn = flag_https->alpn;
		}
		ret = _dns_client_create_socket_tls(server_info, flag_https->hostname, alpn);
	} else if (server_info->type == DNS_SERVER_HTTP3) {
		struct client_dns_server_flag_https *flag_https = NULL;
		const char *alpn = "h3";
		flag_https = &server_info->flags.https;
		if (flag_https->alpn[0] != 0) {
			alpn = flag_https->alpn;
		}
		ret = _dns_client_create_socket_quic(server_info, flag_https->hostname, alpn);
	} else {
		ret = -1;
	}

	pthread_mutex_unlock(&server_info->lock);

	return ret;
}

#define DNS_CLIENT_HTTP2_CLOSE_BATCH 32

/*
 * Lock order is http2_ctx->mutex -> server_info->lock: the HTTP/2 layer does its
 * TLS I/O through bio callbacks that take server_info->lock while holding the
 * context mutex. So closing must never take the context mutex (stream close,
 * context release) while holding server_info->lock.
 *
 * Returns the context still owned by server_info (with a reference), after
 * disconnecting it and closing all of its streams, or NULL.
 */
static struct http2_ctx *_dns_client_close_http2_streams(struct dns_server_info *server_info)
{
	struct http2_ctx *http2_ctx = NULL;
	struct http2_stream *streams[DNS_CLIENT_HTTP2_CLOSE_BATCH];
	struct dns_conn_stream *conn_stream = NULL;
	int count = 0;
	int i = 0;

	pthread_mutex_lock(&server_info->lock);
	http2_ctx = http2_ctx_get(server_info->http2_ctx);
	pthread_mutex_unlock(&server_info->lock);

	if (http2_ctx == NULL) {
		return NULL;
	}

	/* No thread calls bio_read/bio_write for this context after this. */
	http2_ctx_disconnect(http2_ctx);

	do {
		count = 0;
		pthread_mutex_lock(&server_info->lock);
		list_for_each_entry(conn_stream, &server_info->conn_stream_list, server_list)
		{
			if (conn_stream->http2_stream == NULL) {
				continue;
			}

			streams[count++] = conn_stream->http2_stream;
			conn_stream->http2_stream = NULL;
			if (count >= DNS_CLIENT_HTTP2_CLOSE_BATCH) {
				break;
			}
		}
		pthread_mutex_unlock(&server_info->lock);

		for (i = 0; i < count; i++) {
			http2_stream_close(streams[i]);
		}
	} while (count == DNS_CLIENT_HTTP2_CLOSE_BATCH);

	return http2_ctx;
}

void _dns_client_close_socket_ext(struct dns_server_info *server_info, int no_del_conn_list)
{
	dns_server_status server_status = DNS_SERVER_STATUS_DISCONNECTED;
	struct http2_ctx *closed_http2_ctx = NULL;
	struct http2_ctx *http2_ctx_to_put = NULL;
	int close_fd = -1;

	pthread_mutex_lock(&server_info->lock);
	if (server_info->process_depth > 0) {
		/*
		 * Called re-entrantly from inside the HTTP/2 or QUIC poll loop
		 * (e.g. a query callback requested an immediate retry while that
		 * loop is still iterating conn_stream_list / using server_info->ssl
		 * or server_info->http2_ctx). Tearing those down here would free
		 * state the outer loop is still using. Defer the real close until
		 * the outer loop exits, see _dns_client_process_guard_leave().
		 */
		server_info->close_deferred = 1;
		pthread_mutex_unlock(&server_info->lock);
		return;
	}
	pthread_mutex_unlock(&server_info->lock);

again:
	if (server_info->type == DNS_SERVER_HTTPS) {
		closed_http2_ctx = _dns_client_close_http2_streams(server_info);
	}

	pthread_mutex_lock(&server_info->lock);
	if (server_info->process_depth > 0) {
		/* The poll loop was entered meanwhile, let it finish the close. */
		server_info->close_deferred = 1;
		pthread_mutex_unlock(&server_info->lock);
		http2_ctx_put(closed_http2_ctx);
		return;
	}

	if (server_info->http2_ctx != NULL && server_info->http2_ctx != closed_http2_ctx) {
		/* Reconnected meanwhile: its streams were not closed yet, do it outside the lock. */
		pthread_mutex_unlock(&server_info->lock);
		http2_ctx_put(closed_http2_ctx);
		closed_http2_ctx = NULL;
		goto again;
	}
	server_status = server_info->status;
	server_info->status = DNS_SERVER_STATUS_DISCONNECTED;

	if (server_info->ssl) {
		/* Shutdown ssl */
		if (server_status == DNS_SERVER_STATUS_CONNECTED) {
			_ssl_shutdown(server_info);
		}

		if (server_info->type == DNS_SERVER_QUIC || server_info->type == DNS_SERVER_HTTP3) {
			struct dns_conn_stream *conn_stream = NULL;
			struct dns_conn_stream *tmp = NULL;

			list_for_each_entry_safe(conn_stream, tmp, &server_info->conn_stream_list, server_list)
			{
				if (conn_stream->quic_stream) {
#if defined(OSSL_QUIC1_VERSION) && !defined(OPENSSL_NO_QUIC)
					SSL_stream_reset(conn_stream->quic_stream, NULL, 0);
#endif
					SSL_free(conn_stream->quic_stream);
					conn_stream->quic_stream = NULL;
				}

				if (no_del_conn_list == 1) {
					continue;
				}

				conn_stream->server_info = NULL;
				list_del_init(&conn_stream->server_list);
				_dns_client_conn_stream_put(conn_stream);
			}
		}

		SSL_free(server_info->ssl);
		server_info->ssl = NULL;
		server_info->ssl_write_len = -1;
	}

	if (server_info->type == DNS_SERVER_HTTPS) {
		struct dns_conn_stream *conn_stream, *tmp;

		/* HTTP/2 handles were closed by _dns_client_close_http2_streams(). */
		list_splice_init(&server_info->conn_stream_list, &server_info->http2_pending_stream_list);
		if (!no_del_conn_list) {
			list_for_each_entry_safe(conn_stream, tmp, &server_info->http2_pending_stream_list, server_list)
			{
				conn_stream->server_info = NULL;
				list_del_init(&conn_stream->server_list);
				_dns_client_conn_stream_put(conn_stream);
			}
		}
	}

	/* Clean up HTTP/2 context (connection-level), released after unlock */
	http2_ctx_to_put = server_info->http2_ctx;
	server_info->http2_ctx = NULL;

#if defined(OSSL_QUIC1_VERSION) && !defined (OPENSSL_NO_QUIC)
	if (server_info->bio_method) {
		BIO_meth_free(server_info->bio_method);
		server_info->bio_method = NULL;
	}
#endif

	close_fd = server_info->fd;
	if (close_fd > 0 && client.epoll_fd > 0 && close_fd != client.epoll_fd && close_fd != client.fd_wakeup) {
		epoll_ctl(client.epoll_fd, EPOLL_CTL_DEL, close_fd, NULL);
	}

	if (server_info->proxy) {
		proxy_conn_free(server_info->proxy);
		server_info->proxy = NULL;
	} else if (close_fd > 0) {
		close(close_fd);
	}

	server_info->fd = -1;
	tlog(TLOG_DEBUG, "server %s:%d closed.", server_info->ip, server_info->port);

	/* update send recv time */
	time(&server_info->last_send);
	time(&server_info->last_recv);

	pthread_mutex_unlock(&server_info->lock);

	http2_ctx_put(http2_ctx_to_put);
	http2_ctx_put(closed_http2_ctx);
}

void _dns_client_close_socket(struct dns_server_info *server_info)
{
	_dns_client_close_socket_ext(server_info, 0);
}

void _dns_client_shutdown_socket(struct dns_server_info *server_info)
{
	if (server_info->fd <= 0) {
		return;
	}

	switch (server_info->type) {
	case DNS_SERVER_UDP:
		server_info->status = DNS_SERVER_STATUS_CONNECTING;
		atomic_set(&server_info->is_alive, 0);
		return;
		break;
	case DNS_SERVER_TCP:
		if (server_info->fd > 0) {
			shutdown(server_info->fd, SHUT_RDWR);
		}
		break;
	case DNS_SERVER_QUIC:
	case DNS_SERVER_TLS:
	case DNS_SERVER_HTTP3:
	case DNS_SERVER_HTTPS:
		if (server_info->ssl) {
			/* Shutdown ssl */
			if (server_info->status == DNS_SERVER_STATUS_CONNECTED) {
				_ssl_shutdown(server_info);
			}
			shutdown(server_info->fd, SHUT_RDWR);
		}
		atomic_set(&server_info->is_alive, 0);
		break;
	case DNS_SERVER_MDNS:
		break;
	default:
		break;
	}
}

void _dns_client_process_guard_enter(struct dns_server_info *server_info)
{
	pthread_mutex_lock(&server_info->lock);
	server_info->process_depth++;
	pthread_mutex_unlock(&server_info->lock);
}

void _dns_client_process_guard_leave(struct dns_server_info *server_info)
{
	int need_close = 0;

	pthread_mutex_lock(&server_info->lock);
	if (server_info->process_depth > 0) {
		server_info->process_depth--;
	}

	if (server_info->process_depth == 0 && server_info->close_deferred) {
		server_info->close_deferred = 0;
		need_close = 1;
	}
	pthread_mutex_unlock(&server_info->lock);

	if (need_close) {
		_dns_client_close_socket(server_info);
	}
}

int _dns_client_socket_send(struct dns_server_info *server_info)
{
	if (server_info->type == DNS_SERVER_UDP) {
		return -1;
	} else if (server_info->type == DNS_SERVER_TCP) {
		return send(server_info->fd, server_info->send_buff.data, server_info->send_buff.len, MSG_NOSIGNAL);
	} else if (server_info->type == DNS_SERVER_TLS || server_info->type == DNS_SERVER_HTTPS ||
			   server_info->type == DNS_SERVER_QUIC || server_info->type == DNS_SERVER_HTTP3) {
		int write_len = server_info->send_buff.len;
		if (server_info->ssl_write_len > 0) {
			write_len = server_info->ssl_write_len;
			server_info->ssl_write_len = -1;
		}
		server_info->ssl_want_write = 0;

		int ret = _dns_client_socket_ssl_send(server_info, server_info->send_buff.data, write_len);
		if (ret < 0 && errno == EAGAIN) {
			server_info->ssl_write_len = write_len;
			if (_dns_client_ssl_poll_event(server_info, SSL_ERROR_WANT_WRITE) == 0) {
				errno = EAGAIN;
			}
		}
		return ret;
	} else if (server_info->type == DNS_SERVER_MDNS) {
		return -1;
	} else {
		return -1;
	}
}

int _dns_client_socket_recv(struct dns_server_info *server_info)
{
	if (server_info->type == DNS_SERVER_UDP) {
		return -1;
	} else if (server_info->type == DNS_SERVER_TCP) {
		return recv(server_info->fd, server_info->recv_buff.data + server_info->recv_buff.len,
					DNS_TCP_BUFFER - server_info->recv_buff.len, 0);
	} else if (server_info->type == DNS_SERVER_TLS || server_info->type == DNS_SERVER_HTTPS ||
			   server_info->type == DNS_SERVER_QUIC || server_info->type == DNS_SERVER_HTTP3) {
		int ret = _dns_client_socket_ssl_recv(server_info, server_info->recv_buff.data + server_info->recv_buff.len,
											  DNS_TCP_BUFFER - server_info->recv_buff.len);
		if (ret == -SSL_ERROR_WANT_WRITE && errno == EAGAIN) {
			if (_dns_client_ssl_poll_event(server_info, SSL_ERROR_WANT_WRITE) == 0) {
				errno = EAGAIN;
				server_info->ssl_want_write = 1;
			}
		}

		return ret;
	} else if (server_info->type == DNS_SERVER_MDNS) {
		return -1;
	} else {
		return -1;
	}
}

int _dns_client_copy_data_to_buffer(struct dns_server_info *server_info, void *packet, int len)
{
	if (DNS_TCP_BUFFER - server_info->send_buff.len < len) {
		errno = ENOMEM;
		return -1;
	}

	memcpy(server_info->send_buff.data + server_info->send_buff.len, packet, len);
	server_info->send_buff.len += len;

	return 0;
}

int _dns_client_send_data_to_buffer(struct dns_server_info *server_info, void *packet, int len)
{
	struct epoll_event event;

	if (DNS_TCP_BUFFER - server_info->send_buff.len < len) {
		errno = ENOMEM;
		return -1;
	}

	memcpy(server_info->send_buff.data + server_info->send_buff.len, packet, len);
	server_info->send_buff.len += len;

	if (server_info->fd <= 0) {
		errno = ECONNRESET;
		return -1;
	}

	memset(&event, 0, sizeof(event));
	event.events = EPOLLIN | EPOLLOUT;
	event.data.ptr = server_info;
	if (epoll_ctl(client.epoll_fd, EPOLL_CTL_MOD, server_info->fd, &event) != 0) {
		if (errno == ENOENT) {
			/* fd not found, ignore */
			return 0;
		}
		tlog(TLOG_ERROR, "epoll ctl failed, %s", strerror(errno));
		return -1;
	}

	return 0;
}
