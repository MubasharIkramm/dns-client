//Mubashar Ikram=
// CS455 PA-1 DNS Client
// my-dns-client.c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>

#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>

#define DNS_PORT 53
#define DNS_SERVER "8.8.8.8"
#define BUF_MAX 512

//Reads 2 bytes from the packet and converts from network order to host order
static uint16_t read_u16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return ntohs(v);
}

//Reads 4 bytes from the packet and converts from network order to host order
static uint32_t read_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return ntohl(v);
}

//Skips over a domain name in DNS message format.
//Handles labels and compression pointers.
//Returns new offset or -1 on error.
static int skip_name(const uint8_t *msg, size_t msglen, size_t off) {
    if (off >= msglen) return -1;

    while (1) {
        if (off >= msglen) return -1;
        uint8_t len = msg[off];

        // compression pointer: 11xxxxxx
        if ((len & 0xC0) == 0xC0) {
            if (off + 1 >= msglen) return -1;
            return (int)(off + 2);
        }

        // end of name
        if (len == 0) {
            return (int)(off + 1);
        }

        // normal label
        if (len > 63) return -1;
        off += 1;
        if (off + len > msglen) return -1;
        off += len;
    }
}

// Returns bytes written to out (null-terminated), or -1 on error.
static int decode_qname_question(const uint8_t *msg, size_t msglen, size_t off,
                                 char *out, size_t outcap, size_t *out_next_off) {
    size_t oi = 0;

    while (1) {
        if (off >= msglen) return -1;
        uint8_t len = msg[off++];

        if (len == 0) break; // end
        if (len > 63) return -1; // question QNAME should not use compression typically

        if (off + len > msglen) return -1;
        if (oi != 0) {
            if (oi + 1 >= outcap) return -1;
            out[oi++] = '.';
        }
        if (oi + len >= outcap) return -1;
        memcpy(out + oi, msg + off, len);
        oi += len;
        off += len;
    }

    if (oi >= outcap) return -1;
    out[oi] = '\0';
    if (out_next_off) *out_next_off = off;
    return (int)oi;
}

// Encodes "gmu.edu" -> [3]'g''m''u'[3]'e''d''u'[0]
// returns number of bytes written, or -1 on error
static int encode_qname(uint8_t *out, size_t outcap, const char *host) {
    size_t hlen = strlen(host);
    if (hlen == 0) return -1;

    size_t oi = 0;
    size_t label_len = 0;
    size_t label_start = 0;

    for (size_t i = 0; i <= hlen; i++) {
        if (host[i] == '.' || host[i] == '\0') {
            label_len = i - label_start;
            if (label_len == 0 || label_len > 63) return -1;
            if (oi + 1 + label_len >= outcap) return -1;

            out[oi++] = (uint8_t)label_len;
            for (size_t j = 0; j < label_len; j++) {
                out[oi++] = (uint8_t)host[label_start + j];
            }
            label_start = i + 1;
        }
    }
    if (oi + 1 > outcap) return -1;
    out[oi++] = 0; // root terminator
    return (int)oi;
}

static size_t build_dns_query(uint8_t *buf, size_t cap, const char *host, uint16_t id) {
    // DNS header is 12 bytes
    // We'll manually pack: ID, FLAGS, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    if (cap < 12) return 0;
    memset(buf, 0, cap);

    // ID
    *(uint16_t *)(buf + 0) = htons(id);

    // FLAGS: QR=0, OPCODE=0, AA=0, TC=0, RD=1, RA=0, Z=0, RCODE=0
    // RD bit is 0x0100 in network order representation of flags.
    *(uint16_t *)(buf + 2) = htons(0x0100);

    // QDCOUNT = 1
    *(uint16_t *)(buf + 4) = htons(1);

    // ANCOUNT/NSCOUNT/ARCOUNT = 0 already

    size_t offset = 12;

    // Question: QNAME
    int qn = encode_qname(buf + offset, cap - offset, host);
    if (qn < 0) return 0;
    offset += (size_t)qn;

    // QTYPE = 1 (A)
    if (offset + 4 > cap) return 0;
    *(uint16_t *)(buf + offset) = htons(1); offset += 2;

    // QCLASS = 1 (IN)
    *(uint16_t *)(buf + offset) = htons(1); offset += 2;

    return offset;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <host-name>\n", argv[0]);
        return 1;
    }
    const char *host = argv[1];

    srand((unsigned)time(NULL));
    uint16_t id = (uint16_t)(rand() & 0xFFFF);

    uint8_t query[BUF_MAX];
    size_t qlen = build_dns_query(query, sizeof(query), host, id);
    if (qlen == 0) {
        fprintf(stderr, "Failed to build DNS query\n");
        return 1;
    }

    printf("Preparing DNS query..\n");
    printf("Contacting DNS server..\n");

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in server;
    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_port = htons(DNS_PORT);
    if (inet_pton(AF_INET, DNS_SERVER, &server.sin_addr) != 1) {
        fprintf(stderr, "inet_pton failed\n");
        close(sock);
        return 1;
    }

    for (int attempt = 1; attempt <= 3; attempt++) {
        printf("Sending DNS query..\n");

        ssize_t sent = sendto(sock, query, qlen, 0,
                              (struct sockaddr *)&server, sizeof(server));
        if (sent < 0) {
            perror("sendto");
            close(sock);
            return 1;
        }

        //Waits up to 5 seconds for response
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);

        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;

        int ready = select(sock + 1, &rfds, NULL, NULL, &tv);
        if (ready < 0) {
            perror("select");
            close(sock);
            return 1;
        }
        if (ready == 0) {
            printf("Timeout waiting for DNS response (attempt %d of 3)\n", attempt);
            continue;
        }

        uint8_t resp[BUF_MAX];
        ssize_t rlen = recvfrom(sock, resp, sizeof(resp), 0, NULL, NULL);
        if (rlen < 0) {
            perror("recvfrom");
            close(sock);
            return 1;
        }

        printf("DNS response received (attempt %d of 3)\n", attempt);
        printf("Processing DNS response..\n");
        printf("Received %zd bytes\n", rlen);

        //Parse Header
        if ((size_t)rlen < 12) {
            fprintf(stderr, "Response too short\n");
            close(sock);
            return 1;
        }

        uint16_t rid = read_u16(resp + 0);
        uint16_t flags = read_u16(resp + 2);
        uint16_t qd = read_u16(resp + 4);
        uint16_t an = read_u16(resp + 6);
        uint16_t ns = read_u16(resp + 8);
        uint16_t ar = read_u16(resp + 10);

        int qr     = (flags >> 15) & 0x1;
        int opcode = (flags >> 11) & 0xF;
        int aa     = (flags >> 10) & 0x1;
        int tc     = (flags >> 9)  & 0x1;
        int rd     = (flags >> 8)  & 0x1;
        int ra     = (flags >> 7)  & 0x1;
        int z      = (flags >> 4)  & 0x7;
        int rcode  = (flags)       & 0xF;

        printf("----------------------------------------------------------------------------\n");
        printf("header.ID = %u\n", rid);
        printf("header.QR = %d\n", qr);
        printf("header.OPCODE = %d\n", opcode);
        printf("header.AA = %d\n", aa);
        printf("header.TC = %d\n", tc);
        printf("header.RD = %d\n", rd);
        printf("header.RA = %d\n", ra);
        printf("header.Z = %d\n", z);
        printf("header.RCODE = %d\n", rcode);
        printf("header.QDCOUNT = %u\n", qd);
        printf("header.ANCOUNT = %u\n", an);
        printf("header.NSCOUNT = %u\n", ns);
        printf("header.ARCOUNT = %u\n", ar);
        printf("header.FLAGS = 0x%04x\n", flags);

        //Parse Question
        size_t off = 12;
        char qname[256];
        size_t after_qname = 0;
        if (qd > 0) {
            if (decode_qname_question(resp, (size_t)rlen, off, qname, sizeof(qname), &after_qname) < 0) {
                fprintf(stderr, "Failed to decode question QNAME\n");
                close(sock);
                return 1;
            }
            off = after_qname;
            if (off + 4 > (size_t)rlen) {
                fprintf(stderr, "Truncated question section\n");
                close(sock);
                return 1;
            }
            uint16_t qtype = read_u16(resp + off); off += 2;
            uint16_t qclass = read_u16(resp + off); off += 2;

            printf("question.QNAME = %s\n", qname);
            printf("question.QTYPE = %u\n", qtype);
            printf("question.QCLASS = %u\n", qclass);
        }

        //Parse3 Answers
        for (uint16_t i = 0; i < an; i++) {
            int noff = skip_name(resp, (size_t)rlen, off);
            if (noff < 0) {
                fprintf(stderr, "Failed to skip answer NAME\n");
                close(sock);
                return 1;
            }
            off = (size_t)noff;

            if (off + 10 > (size_t)rlen) {
                fprintf(stderr, "Truncated answer RR header\n");
                close(sock);
                return 1;
            }

            uint16_t atype = read_u16(resp + off); off += 2;
            uint16_t aclass = read_u16(resp + off); off += 2;
            uint32_t ttl = read_u32(resp + off); off += 4;
            uint16_t rdlen = read_u16(resp + off); off += 2;

            if (off + rdlen > (size_t)rlen) {
                fprintf(stderr, "Truncated RDATA\n");
                close(sock);
                return 1;
            }
            printf("answer[%u].NAME = %s\n", i, qname);
            printf("answer[%u].TYPE = %u\n", i, atype);
            printf("answer[%u].CLASS = %u\n", i, aclass);
            printf("answer[%u].TTL = %u\n", i, ttl);
            printf("answer[%u].RDLENGTH = %u\n", i, rdlen);

            // Only A records (TYPE=1) with IPv4 (length 4)
            if (atype == 1 && rdlen == 4) {
                char ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, resp + off, ip, sizeof(ip));
                printf("answer[%u].RDATA = %s\n", i, ip);
            } else {
                printf("answer[%u].RDATA = (non-A or unexpected length)\n", i);
            }

            off += rdlen;
        }

        printf("---------------------------------------------------------------------------\n");

        close(sock);
        return 0;
    }

    fprintf(stderr, "Error: timeout. No response after 3 attempts.\n");
    close(sock);
    return 1;
}
