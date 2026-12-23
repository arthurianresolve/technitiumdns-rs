// Linux-only fixture for the isolated S03 wildcard listener. Both trials
// receive the same real loopback datagram and inspect the same IP_PKTINFO.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
    ssize_t n = syscall(SYS_recvmsg, fd, msg, flags);
    if (n <= 0)
        return n;

    const char *mode = getenv("S03_PKTINFO");
    struct sockaddr_in bound;
    socklen_t len = sizeof(bound);
    if (!mode || getsockname(fd, (struct sockaddr *)&bound, &len) ||
        len != sizeof(bound) || bound.sin_family != AF_INET ||
        bound.sin_port != htons(54053) || bound.sin_addr.s_addr != INADDR_ANY)
        return n;

    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        if (c->cmsg_level != IPPROTO_IP || c->cmsg_type != IP_PKTINFO ||
            c->cmsg_len != CMSG_LEN(sizeof(struct in_pktinfo)))
            continue;
        struct in_pktinfo *info = (struct in_pktinfo *)CMSG_DATA(c);
        if (info->ipi_ifindex != 1 || info->ipi_addr.s_addr != htonl(INADDR_LOOPBACK))
            continue;
        if (strcmp(mode, "unspecified") == 0)
            info->ipi_addr.s_addr = INADDR_ANY;
        fprintf(stderr, "lo IP_PKTINFO 127.0.0.1 -> %s\n", inet_ntoa(info->ipi_addr));
    }
    return n;
}
