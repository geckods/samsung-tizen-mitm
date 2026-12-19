/* cert-write-oracle.c — non-destructive app-tier write check for the S95C telemetry CA anchor.
 *
 * It never modifies the anchor: the only write attempted is zero bytes on an
 * O_WRONLY|O_APPEND descriptor. The self-control file proves the probe can write
 * somewhere in the same run.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CTRL   "/tmp/certw_ctl.XXXXXX"

int main(int argc, char **argv) {
    if (argc != 2 || !argv[1][0]) {
        fprintf(stderr, "usage: %s <path-to-vdca.pem>\n", argv[0]);
        return 2;
    }
    const char *target = argv[1];
    printf("uid=%lu euid=%lu gid=%lu\n",
           (unsigned long)getuid(), (unsigned long)geteuid(), (unsigned long)getgid());
    char sm[128] = {0};
    int sf = open("/proc/self/attr/current", O_RDONLY);
    if (sf >= 0) {
        ssize_t sr = read(sf, sm, sizeof(sm) - 1);
        (void)sr;
        close(sf);
    }
    printf("smack=%s\n", sm);

    struct stat st;
    if (stat(target, &st) != 0) {
        printf("TARGET %s stat=FAIL %s\n", target, strerror(errno));
    } else {
        printf("TARGET %s mode=%04o uid=%u gid=%u size=%ld\n",
               target, (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid,
               (unsigned)st.st_gid, (long)st.st_size);
    }

    errno = 0;
    printf("access(R)=%s\n", access(target, R_OK) == 0 ? "OK" : strerror(errno));
    errno = 0;
    printf("access(W)=%s\n", access(target, W_OK) == 0 ? "OK" : strerror(errno));

    errno = 0;
    int fd = open(target, O_WRONLY | O_APPEND);
    if (fd < 0) {
        printf("open(O_WRONLY|O_APPEND)=FAIL %s\n", strerror(errno));
        printf("VERDICT WRITE_DENIED\n");
    } else {
        errno = 0;
        ssize_t n = write(fd, "", 0);
        printf("write(fd,\"\",0)=%zd errno=%d(%s)\n", n, errno, strerror(errno));
        close(fd);
        if (n == 0) printf("VERDICT ZERO_BYTE_WRITE_OK\n");
        else printf("VERDICT WRITE_FAILED\n");
    }

    errno = 0;
    char ctrl[] = CTRL;
    int cfd = mkstemp(ctrl);
    if (cfd < 0) {
        printf("SELF-CONTROL open=FAIL %s\n", strerror(errno));
        printf("SELF-CONTROL=CONTROL_FAILED\n");
        return 2;
    }
    errno = 0;
    ssize_t cn = write(cfd, "", 0);
    int cerr = errno;
    close(cfd);
    unlink(ctrl);
    printf("SELF-CONTROL write(fd,\"\",0)=%zd errno=%d(%s)\n", cn, cerr, strerror(cerr));
    printf("SELF-CONTROL=%s\n", cn == 0 ? "ZERO_BYTE_WRITE_OK" : "CONTROL_FAILED");
    return cn == 0 ? 0 : 2;
}
