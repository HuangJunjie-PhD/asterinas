// SPDX-License-Identifier: MPL-2.0

#include <errno.h>
#include <fcntl.h>
#include <linux/tdx-guest.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* REPORTDATA starts at byte 128 of the TDREPORT's REPORTMACSTRUCT. */
#define REPORTDATA_OFFSET 128

_Static_assert(TDX_REPORTDATA_LEN == 64, "unexpected REPORTDATA size");
_Static_assert(TDX_REPORT_LEN == 1024, "unexpected TDREPORT size");

static int check_report(int fd, unsigned char seed)
{
	struct tdx_report_req req = { 0 };
	unsigned char expected[TDX_REPORTDATA_LEN];

	for (size_t i = 0; i < sizeof(expected); i++)
		expected[i] = seed + i;
	memcpy(req.reportdata, expected, sizeof(expected));

	if (ioctl(fd, TDX_CMD_GET_REPORT0, &req) < 0) {
		perror("TDX_CMD_GET_REPORT0");
		return 1;
	}

	if (memcmp(req.tdreport + REPORTDATA_OFFSET, expected,
		   sizeof(expected))) {
		fprintf(stderr, "TDREPORT contains unexpected REPORTDATA\n");
		return 1;
	}
	return 0;
}

int main(void)
{
	int fd = open("/dev/tdx_guest", O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		if (errno == ENOENT) {
			puts("SKIP: /dev/tdx_guest is absent");
			return 0;
		}
		perror("open /dev/tdx_guest");
		return 1;
	}

	int failed = check_report(fd, 1) || check_report(fd, 129);

	close(fd);
	if (failed)
		return 1;
	puts("PASS: both TDREPORTs contain the requested REPORTDATA");
	return 0;
}
