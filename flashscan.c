
/*
 * flashscan - Fast & Lightweight Concurrent Port Scanner
 *
 * Features:
 *   - Concurrent TCP Connect Scan
 *   - SYN Scan (requires root privileges)
 *   - Basic Service Detection
 *   - Output to File
 *   - Port Range Support
 *
 * Compile:
 *   gcc -O2 -Wall -pthread flashscan.c -o flashscan
 *
 * Usage:
 *   ./flashscan -t 192.168.1.1 -p 1-1000,3389,8080 -T 200
 *
 * SYN Scan:
 *   sudo ./flashscan -t 192.168.1.1 -p 1-1000 -S
 *
 * Output:
 *   ./flashscan -t 192.168.1.1 -p 1-1000 -o results.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include <errno.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <time.h>
#include <stdint.h>

#ifdef __linux__
#include <netinet/ip.h>
#include <netinet/tcp.h>
#endif

#define MAX_PORTS       65536
#define DEFAULT_THREADS 100
#define DEFAULT_TIMEOUT 800

#define SCAN_CONNECT 0
#define SCAN_SYN     1

typedef struct {
    char *target;
    int *ports;
    int port_count;
    int threads;
    int timeout_ms;
    int open_count;
    int next_index;
    int scan_mode;
    FILE *output;
    pthread_mutex_t lock;
} scan_ctx_t;

/* ---------------- Utility ---------------- */

void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags >= 0)
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

int parse_ports(const char *str, int *ports) {
    char *copy = strdup(str);

    if (!copy)
        return 0;

    char *token = strtok(copy, ",");
    int count = 0;

    while (token && count < MAX_PORTS) {
        if (strchr(token, '-')) {
            int start, end;

            if (sscanf(token, "%d-%d", &start, &end) == 2) {
                if (start > end) {
                    int t = start;
                    start = end;
                    end = t;
                }

                for (int p = start;
                     p <= end && p <= 65535 && count < MAX_PORTS;
                     p++) {

                    if (p >= 1)
                        ports[count++] = p;
                }
            }
        } else {
            int p = atoi(token);

            if (p >= 1 && p <= 65535)
                ports[count++] = p;
        }

        token = strtok(NULL, ",");
    }

    free(copy);
    return count;
}

void shuffle(int *array, int n) {
    for (int i = n - 1; i > 0; i--) {
        int j = rand() % (i + 1);

        int tmp = array[i];
        array[i] = array[j];
        array[j] = tmp;
    }
}

/* ---------------- Service Detection ---------------- */

/*
 * Basic port-based service identification.
 * This is a hint, not definitive service fingerprinting.
 */

const char *detect_service(int port) {
    switch (port) {
        case 20:   return "FTP-DATA";
        case 21:   return "FTP";
        case 22:   return "SSH";
        case 23:   return "TELNET";
        case 25:   return "SMTP";
        case 53:   return "DNS";
        case 67:   return "DHCP";
        case 68:   return "DHCP";
        case 69:   return "TFTP";
        case 80:   return "HTTP";
        case 110:  return "POP3";
        case 111:  return "RPCBIND";
        case 123:  return "NTP";
        case 135:  return "MSRPC";
        case 139:  return "NETBIOS";
        case 143:  return "IMAP";
        case 161:  return "SNMP";
        case 389:  return "LDAP";
        case 443:  return "HTTPS";
        case 445:  return "SMB";
        case 465:  return "SMTPS";
        case 587:  return "SMTP-SUBMISSION";
        case 636:  return "LDAPS";
        case 993:  return "IMAPS";
        case 995:  return "POP3S";
        case 1433: return "MSSQL";
        case 1521: return "ORACLE";
        case 2049: return "NFS";
        case 3306: return "MYSQL";
        case 3389: return "RDP";
        case 5432: return "POSTGRESQL";
        case 5900: return "VNC";
        case 6379: return "REDIS";
        case 8080: return "HTTP-PROXY";
        case 8443: return "HTTPS-ALT";
        case 27017: return "MONGODB";
        default:   return "UNKNOWN";
    }
}

/* ---------------- Output Handling ---------------- */

void report_open(scan_ctx_t *ctx, int port, const char *state) {
    const char *service = detect_service(port);

    pthread_mutex_lock(&ctx->lock);

    ctx->open_count++;

    printf("\033[32m[OPEN]\033[0m %s:%d  %-18s %s\n",
           ctx->target, port, service, state);

    fflush(stdout);

    if (ctx->output) {
        fprintf(ctx->output, "%s,%d,%s,%s\n",
                ctx->target, port, service, state);

        fflush(ctx->output);
    }

    pthread_mutex_unlock(&ctx->lock);
}

/* ---------------- TCP Connect Scanner ---------------- */

int probe_port(const char *ip, int port, int timeout_ms) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);

    if (sock < 0)
        return 0;

    set_nonblocking(sock);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));

    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(sock);
        return 0;
    }

    int res = connect(sock, (struct sockaddr *)&addr, sizeof(addr));

    if (res == 0) {
        close(sock);
        return 1;
    }

    if (errno != EINPROGRESS) {
        close(sock);
        return 0;
    }

    fd_set wr;
    FD_ZERO(&wr);
    FD_SET(sock, &wr);

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    res = select(sock + 1, NULL, &wr, NULL, &tv);

    if (res > 0) {
        int so_error = 0;
        socklen_t len = sizeof(so_error);

        getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);

        close(sock);
        return so_error == 0;
    }

    close(sock);
    return 0;
}

/* ---------------- SYN Scan ---------------- */

#ifdef __linux__

static uint16_t checksum(const void *data, int len) {
    const uint16_t *ptr = data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }

    if (len)
        sum += *(const uint8_t *)ptr;

    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return (uint16_t)~sum;
}

struct pseudo_header {
    uint32_t source;
    uint32_t dest;
    uint8_t reserved;
    uint8_t protocol;
    uint16_t tcp_length;
};

uint16_t tcp_checksum(struct iphdr *ip, struct tcphdr *tcp) {
    struct pseudo_header pseudo;

    pseudo.source = ip->saddr;
    pseudo.dest = ip->daddr;
    pseudo.reserved = 0;
    pseudo.protocol = IPPROTO_TCP;
    pseudo.tcp_length = htons(sizeof(struct tcphdr));

    unsigned char buffer[
        sizeof(struct pseudo_header) + sizeof(struct tcphdr)
    ];

    memcpy(buffer, &pseudo, sizeof(pseudo));
    memcpy(buffer + sizeof(pseudo), tcp, sizeof(*tcp));

    return checksum(buffer, sizeof(buffer));
}

/* Determine the local source address used to reach the target. */

int get_source_ip(const char *target, struct in_addr *source) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);

    if (sock < 0)
        return -1;

    struct sockaddr_in remote;
    memset(&remote, 0, sizeof(remote));

    remote.sin_family = AF_INET;
    remote.sin_port = htons(53);

    if (inet_pton(AF_INET, target, &remote.sin_addr) != 1) {
        close(sock);
        return -1;
    }

    if (connect(sock, (struct sockaddr *)&remote, sizeof(remote)) < 0) {
        close(sock);
        return -1;
    }

    struct sockaddr_in local;
    socklen_t len = sizeof(local);

    if (getsockname(sock, (struct sockaddr *)&local, &len) < 0) {
        close(sock);
        return -1;
    }

    *source = local.sin_addr;

    close(sock);
    return 0;
}

/*
 * Return values:
 *   1  = SYN-ACK received (open)
 *   0  = RST received (closed)
 *  -1  = No valid response (filtered/timeout)
 */

int syn_probe(const char *target, int port, int timeout_ms) {
    struct in_addr source_ip;

    if (get_source_ip(target, &source_ip) < 0)
        return -1;

    int send_sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);

    if (send_sock < 0)
        return -1;

    int recv_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);

    if (recv_sock < 0) {
        close(send_sock);
        return -1;
    }

    int one = 1;

    if (setsockopt(send_sock, IPPROTO_IP, IP_HDRINCL,
                   &one, sizeof(one)) < 0) {
        close(send_sock);
        close(recv_sock);
        return -1;
    }

    struct {
        struct iphdr ip;
        struct tcphdr tcp;
    } packet;

    memset(&packet, 0, sizeof(packet));

    static unsigned int sequence = 0;
    unsigned int current = __sync_add_and_fetch(&sequence, 1);

    unsigned short source_port = 40000 + (current % 20000);

    packet.ip.version = 4;
    packet.ip.ihl = 5;
    packet.ip.tot_len = htons(sizeof(packet));
    packet.ip.id = htons((unsigned short)current);
    packet.ip.ttl = 64;
    packet.ip.protocol = IPPROTO_TCP;
    packet.ip.saddr = source_ip.s_addr;

    struct sockaddr_in destination;
    memset(&destination, 0, sizeof(destination));

    destination.sin_family = AF_INET;
    destination.sin_port = htons(port);

    if (inet_pton(AF_INET, target, &destination.sin_addr) != 1) {
        close(send_sock);
        close(recv_sock);
        return -1;
    }

    packet.ip.daddr = destination.sin_addr.s_addr;

    packet.tcp.source = htons(source_port);
    packet.tcp.dest = htons(port);
    packet.tcp.seq = htonl(current);
    packet.tcp.doff = 5;
    packet.tcp.syn = 1;
    packet.tcp.window = htons(64240);

    packet.ip.check = checksum(&packet.ip, sizeof(packet.ip));
    packet.tcp.check = tcp_checksum(&packet.ip, &packet.tcp);

    if (sendto(send_sock, &packet, sizeof(packet), 0,
               (struct sockaddr *)&destination,
               sizeof(destination)) < 0) {
        close(send_sock);
        close(recv_sock);
        return -1;
    }

    close(send_sock);

    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);

    int result = -1;

    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &now);

        long elapsed =
            (now.tv_sec - start.tv_sec) * 1000 +
            (now.tv_nsec - start.tv_nsec) / 1000000;

        int remaining = timeout_ms - (int)elapsed;

        if (remaining <= 0)
            break;

        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(recv_sock, &readfds);

        struct timeval tv;
        tv.tv_sec = remaining / 1000;
        tv.tv_usec = (remaining % 1000) * 1000;

        int ready = select(recv_sock + 1, &readfds, NULL, NULL, &tv);

        if (ready <= 0)
            break;

        unsigned char buffer[65536];

        int received = recv(recv_sock, buffer, sizeof(buffer), 0);

        if (received < (int)(sizeof(struct iphdr) +
                             sizeof(struct tcphdr)))
            continue;

        struct iphdr *ip = (struct iphdr *)buffer;

        if (ip->version != 4 || ip->ihl < 5 ||
            ip->protocol != IPPROTO_TCP)
            continue;

        int ip_len = ip->ihl * 4;

        if (received < ip_len + (int)sizeof(struct tcphdr))
            continue;

        struct tcphdr *tcp =
            (struct tcphdr *)(buffer + ip_len);

        if (ip->saddr != destination.sin_addr.s_addr ||
            ip->daddr != source_ip.s_addr ||
            ntohs(tcp->source) != port ||
            ntohs(tcp->dest) != source_port)
            continue;

        if (tcp->syn && tcp->ack) {
            result = 1;
            break;
        }

        if (tcp->rst) {
            result = 0;
            break;
        }
    }

    close(recv_sock);
    return result;
}

#else

int syn_probe(const char *target, int port, int timeout_ms) {
    (void)target;
    (void)port;
    (void)timeout_ms;
    return -1;
}

#endif

/* ---------------- Worker ---------------- */

void *worker(void *arg) {
    scan_ctx_t *ctx = (scan_ctx_t *)arg;

    while (1) {
        int idx;

        pthread_mutex_lock(&ctx->lock);

        if (ctx->next_index >= ctx->port_count) {
            pthread_mutex_unlock(&ctx->lock);
            break;
        }

        idx = ctx->next_index++;

        pthread_mutex_unlock(&ctx->lock);

        int port = ctx->ports[idx];

        if (ctx->scan_mode == SCAN_CONNECT) {
            if (probe_port(ctx->target, port, ctx->timeout_ms)) {
                report_open(ctx, port, "TCP Connect");
            }
        } else {
            int result = syn_probe(
                ctx->target,
                port,
                ctx->timeout_ms
            );

            if (result == 1) {
                report_open(ctx, port, "SYN-ACK");
            }
        }
    }

    return NULL;
}

/* ---------------- Main ---------------- */

void print_usage(const char *prog) {
    printf("flashscan - Fast concurrent port scanner\n\n");

    printf("Usage:\n");
    printf("  %s -t <target> -p <ports> [options]\n\n", prog);

    printf("Options:\n");
    printf("  -t <target>     IP or hostname (required)\n");
    printf("  -p <ports>      Ports (e.g. 80,443,1-1000)\n");
    printf("  -T <threads>    Number of threads (default: %d)\n",
           DEFAULT_THREADS);
    printf("  -w <ms>         Timeout in milliseconds (default: %d)\n",
           DEFAULT_TIMEOUT);
    printf("  -S              Enable SYN scan (requires root)\n");
    printf("  -o <file>       Save results to file\n");
    printf("  -h              Show this help\n\n");

    printf("Examples:\n");
    printf("  %s -t 192.168.1.1 -p 1-1024\n", prog);

    printf("  %s -t 192.168.1.1 -p 22,80,443 -o results.txt\n",
           prog);

    printf("  sudo %s -t 192.168.1.1 -p 1-1000 -S\n", prog);
}

int main(int argc, char *argv[]) {
    char *target = NULL;
    char *port_str = NULL;
    char *output_file = NULL;

    int threads = DEFAULT_THREADS;
    int timeout_ms = DEFAULT_TIMEOUT;
    int scan_mode = SCAN_CONNECT;

    int opt;

    while ((opt = getopt(argc, argv, "t:p:T:w:o:Sh")) != -1) {
        switch (opt) {
            case 't':
                target = optarg;
                break;

            case 'p':
                port_str = optarg;
                break;

            case 'T':
                threads = atoi(optarg);
                break;

            case 'w':
                timeout_ms = atoi(optarg);
                break;

            case 'o':
                output_file = optarg;
                break;

            case 'S':
                scan_mode = SCAN_SYN;
                break;

            case 'h':
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (!target || !port_str ||
        threads < 1 || threads > 1024 ||
        timeout_ms < 1 || timeout_ms > 60000) {
        print_usage(argv[0]);
        return 1;
    }

    if (scan_mode == SCAN_SYN && geteuid() != 0) {
        fprintf(stderr,
                "[!] SYN scan requires root privileges.\n");
        fprintf(stderr,
                "[!] Run with sudo.\n");
        return 1;
    }

#ifndef __linux__
    if (scan_mode == SCAN_SYN) {
        fprintf(stderr,
                "[!] SYN scan is currently supported on Linux only.\n");
        return 1;
    }
#endif

    /* Resolve hostname */

    struct addrinfo hints, *res = NULL;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(target, NULL, &hints, &res) != 0 || !res) {
        fprintf(stderr, "[!] Cannot resolve host: %s\n", target);
        return 1;
    }

    char ip[INET_ADDRSTRLEN];

    struct sockaddr_in *addr = (struct sockaddr_in *)res->ai_addr;

    if (!inet_ntop(AF_INET, &addr->sin_addr, ip, sizeof(ip))) {
        freeaddrinfo(res);
        return 1;
    }

    freeaddrinfo(res);

    /* Parse ports */

    int *ports = malloc(MAX_PORTS * sizeof(int));

    if (!ports) {
        fprintf(stderr, "[!] Memory allocation failed\n");
        return 1;
    }

    int port_count = parse_ports(port_str, ports);

    if (port_count == 0) {
        fprintf(stderr, "[!] No valid ports specified\n");
        free(ports);
        return 1;
    }

    /* Shuffle ports */

    srand((unsigned int)time(NULL));
    shuffle(ports, port_count);

    /* Open output file */

    FILE *output = NULL;

    if (output_file) {
        output = fopen(output_file, "w");

        if (!output) {
            perror("[!] Cannot open output file");
            free(ports);
            return 1;
        }

        fprintf(output, "Target,Port,Service,State\n");
    }

    printf("\033[36m[*]\033[0m Target   : %s (%s)\n",
           target, ip);

    printf("\033[36m[*]\033[0m Ports    : %d\n",
           port_count);

    printf("\033[36m[*]\033[0m Threads  : %d\n",
           threads);

    printf("\033[36m[*]\033[0m Timeout  : %d ms\n",
           timeout_ms);

    printf("\033[36m[*]\033[0m Scan     : %s\n",
           scan_mode == SCAN_SYN ? "SYN" : "TCP Connect");

    if (output_file)
        printf("\033[36m[*]\033[0m Output   : %s\n", output_file);

    printf("\n");

    scan_ctx_t ctx = {
        .target = ip,
        .ports = ports,
        .port_count = port_count,
        .threads = threads,
        .timeout_ms = timeout_ms,
        .open_count = 0,
        .next_index = 0,
        .scan_mode = scan_mode,
        .output = output,
        .lock = PTHREAD_MUTEX_INITIALIZER
    };

    pthread_t *tids = malloc(threads * sizeof(pthread_t));

    if (!tids) {
        fprintf(stderr, "[!] Thread allocation failed\n");

        if (output)
            fclose(output);

        pthread_mutex_destroy(&ctx.lock);
        free(ports);
        return 1;
    }

    struct timespec start, end;

    clock_gettime(CLOCK_MONOTONIC, &start);

    int created = 0;

    for (int i = 0; i < threads; i++) {
        if (pthread_create(&tids[i], NULL, worker, &ctx) != 0) {
            fprintf(stderr, "[!] Failed to create thread %d\n", i);
            break;
        }

        created++;
    }

    for (int i = 0; i < created; i++)
        pthread_join(tids[i], NULL);

    clock_gettime(CLOCK_MONOTONIC, &end);

    double elapsed =
        (end.tv_sec - start.tv_sec) +
        (end.tv_nsec - start.tv_nsec) / 1e9;

    printf("\n\033[36m[+]\033[0m Scan finished in %.2f seconds\n",
           elapsed);

    printf("\033[36m[+]\033[0m Open ports: %d\n",
           ctx.open_count);

    if (output_file)
        printf("\033[36m[+]\033[0m Results saved to: %s\n",
               output_file);

    if (output)
        fclose(output);

    pthread_mutex_destroy(&ctx.lock);

    free(ports);
    free(tids);

    return 0;
}
