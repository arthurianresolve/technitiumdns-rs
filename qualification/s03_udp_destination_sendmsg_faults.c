#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned int matching_calls;
static int injected;

static int is_dns_listener(int fd) {
    struct sockaddr_in local = {0};
    socklen_t length = sizeof(local);
    if (syscall(SYS_getsockname, fd, &local, &length) != 0)
        return 0;
    return length == sizeof(local) && local.sin_family == AF_INET
        && local.sin_port == htons(54053) && local.sin_addr.s_addr == htonl(INADDR_ANY);
}

ssize_t sendmsg(int fd, const struct msghdr *message, int flags) {
    const char *mode = getenv("S03_SENDMSG_MODE");
    if (!mode || !is_dns_listener(fd))
        return (ssize_t)syscall(SYS_sendmsg, fd, message, flags);

    matching_calls++;
    if (!injected && strcmp(mode, "short") == 0) {
        injected = 1;
        fprintf(stderr, "S03_SENDMSG mode=short call=%u return=1\n", matching_calls);
        return 1;
    }
    if (!injected && strcmp(mode, "would-block") == 0) {
        injected = 1;
        errno = EAGAIN;
        fprintf(stderr, "S03_SENDMSG mode=would-block call=%u errno=EAGAIN\n", matching_calls);
        return -1;
    }
    if (!injected && strcmp(mode, "io-error") == 0) {
        injected = 1;
        errno = EIO;
        fprintf(stderr, "S03_SENDMSG mode=io-error call=%u errno=EIO\n", matching_calls);
        return -1;
    }

    long result = syscall(SYS_sendmsg, fd, message, flags);
    fprintf(stderr, "S03_SENDMSG mode=%s call=%u result=%ld\n", mode, matching_calls, result);
    return (ssize_t)result;
}
