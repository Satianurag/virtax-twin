/*
 * Virtax Twin controlled-scenario beacon — BENIGN.
 *
 * NOT malware: no shell, no persistence, no evasion, no privilege changes, no
 * real command-and-control. It connects to a mock C2 listener that you run
 * yourself on the lab network, sends one marker line, logs the reply, and
 * exits (or loops with --loop for the replay differential).
 *
 * Marker strings are intentional YARA ground truth for the controlled
 * scenario (see scenario/rules/twin_beacon.yar and docs/scenario.md).
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static const char *MARKER = "TWIN_BENIGN_BEACON_MARKER_7f3a9c";
static const char *PROTO = "TWIN-BENIGN-BEACON v1";

static void sleep_seconds(int seconds) {
    struct timespec ts;
    ts.tv_sec = seconds;
    ts.tv_nsec = 0;
    nanosleep(&ts, NULL);
}

static int attempt(const char *host, const char *port, const char *log_path) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || res == NULL) {
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    int ok = connect(fd, res->ai_addr, res->ai_addrlen) == 0;
    freeaddrinfo(res);
    if (!ok) {
        close(fd);
        return -1;
    }
    char hostname[128] = "unknown";
    gethostname(hostname, sizeof hostname - 1);
    char line[512];
    int n = snprintf(line, sizeof line, "%s host=%s pid=%ld marker=%s\n", PROTO,
                     hostname, (long)getpid(), MARKER);
    if (n <= 0 || send(fd, line, (size_t)n, 0) < 0) {
        close(fd);
        return -1;
    }
    char reply[256];
    ssize_t r = recv(fd, reply, sizeof reply - 1, 0);
    if (r > 0) {
        reply[r] = '\0';
    } else {
        reply[0] = '\0';
    }
    close(fd);
    FILE *f = fopen(log_path, "a");
    if (f != NULL) {
        fprintf(f, "sent: %sreply: %s\n", line, reply[0] ? reply : "(none)\n");
        fclose(f);
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *host = "127.0.0.1";
    const char *port = "4444";
    const char *log_path = "/tmp/twin-beacon.log";
    int attempts = 3;
    int delay = 2;
    int loop = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = argv[++i];
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            log_path = argv[++i];
        } else if (strcmp(argv[i], "--attempts") == 0 && i + 1 < argc) {
            attempts = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--delay") == 0 && i + 1 < argc) {
            delay = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--loop") == 0) {
            loop = 1;
        } else {
            fprintf(stderr,
                    "usage: %s [--host H] [--port P] [--attempts N] [--delay S] [--loop] [--log FILE]\n",
                    argv[0]);
            return 2;
        }
    }
    FILE *f = fopen(log_path, "a");
    if (f != NULL) {
        fprintf(f, "beacon start pid=%ld c2=%s:%s marker=%s proto=%s\n", (long)getpid(),
                host, port, MARKER, PROTO);
        fclose(f);
    }
    int answered = 0;
    for (int i = 0; loop || i < attempts; i++) {
        if (attempt(host, port, log_path) == 0) {
            answered++;
        }
        if (loop || i + 1 < attempts) {
            sleep_seconds(delay > 0 ? delay : 0);
        }
    }
    return answered > 0 ? 0 : 1;
}
