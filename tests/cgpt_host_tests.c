/* Copyright 2026 The ChromiumOS Authors
 * Use of this source code is governed by a BSD-style license that can be
 * found in the LICENSE file.
 *
 * Host unit tests for CgptReadTable() in vboot_host.
 */

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

#include "../cgpt/cgpt.h"
#include "cgptlib_internal.h"
#include "common/tests.h"
#include "crc32.h"
#include "gpt.h"
#include "vboot_host.h"

#define ME "cgpt_host_tests"

#define TEST_SECTOR_BYTES 512
#define TEST_DRIVE_SECTORS 1024
#define TEST_ENTRIES_SECTORS 32
#define TEST_FIRST_USABLE_LBA (2 + TEST_ENTRIES_SECTORS)
#define TEST_LAST_USABLE_LBA (TEST_DRIVE_SECTORS - 2 - TEST_ENTRIES_SECTORS)

static const char *tmp_dir;

int GenerateGuid(Guid *newguid)
{
	uuid_generate(newguid->u.raw);
	return CGPT_OK;
}

static Guid make_unique_guid(uint32_t seed)
{
	Guid g = {{{seed, 0xd450, 0x44bc, 0xa6, 0x93, {0xb8, 0xac, 0x75, 0x5f, 0xcd, 0x48}}}};
	return g;
}

static void write_bytes_at(int fd, off_t offset, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t remaining = len;

	while (remaining > 0) {
		ssize_t n = pwrite(fd, p, remaining, offset);
		if (n <= 0)
			die("pwrite failed at offset %lld\n", (long long)offset);
		p += n;
		offset += n;
		remaining -= n;
	}
}

static void read_bytes_at(int fd, off_t offset, void *buf, size_t len)
{
	uint8_t *p = buf;
	size_t remaining = len;

	while (remaining > 0) {
		ssize_t n = pread(fd, p, remaining, offset);
		if (n <= 0)
			die("pread failed at offset %lld\n", (long long)offset);
		p += n;
		offset += n;
		remaining -= n;
	}
}

static void create_blank_gpt(const char *path, uint64_t sectors)
{
	int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
	if (fd < 0)
		die("Failed to create %s\n", path);
	if (ftruncate(fd, (off_t)(sectors * TEST_SECTOR_BYTES)) != 0)
		die("Failed to ftruncate %s\n", path);
	close(fd);

	CgptCreateParams params = {
		.drive_name = path,
	};
	if (CgptCreate(&params) != CGPT_OK)
		die("CgptCreate failed for %s\n", path);
}

static void add_test_partition(const char *path, uint32_t partition, uint64_t begin,
			       uint64_t size, const Guid *type, uint32_t unique_seed)
{
	CgptAddParams params = {
		.drive_name = path,
		.partition = partition,
		.begin = begin,
		.size = size,
		.type_guid = *type,
		.unique_guid = make_unique_guid(unique_seed),
		.set_begin = 1,
		.set_size = 1,
		.set_type = 1,
		.set_unique = 1,
	};
	if (CgptAdd(&params) != CGPT_OK)
		die("CgptAdd failed for partition %u\n", partition);
}

static void recompute_gpt_crcs(GptHeader *h, const GptEntry *entries)
{
	h->entries_crc32 =
		Crc32((const uint8_t *)entries, h->size_of_entry * h->number_of_entries);
	h->header_crc32 = 0;
	h->header_crc32 = Crc32((const uint8_t *)h, h->size);
}

struct recorded_entry {
	uint32_t partition;
	uint64_t starting_lba;
	uint64_t ending_lba;
	Guid type;
	Guid unique;
};

struct record_ctx {
	struct recorded_entry entries[MAX_NUMBER_OF_ENTRIES];
	uint32_t count;
	const void *expected_self;
	int context_mismatch;
};

static void record_callback(uint32_t partition, const GptEntry *entry, void *context)
{
	struct record_ctx *ctx = context;

	if (!ctx || ctx != ctx->expected_self) {
		if (ctx)
			ctx->context_mismatch = 1;
		return;
	}
	if (ctx->count < MAX_NUMBER_OF_ENTRIES) {
		struct recorded_entry *dst = &ctx->entries[ctx->count++];
		dst->partition = partition;
		dst->starting_lba = entry->starting_lba;
		dst->ending_lba = entry->ending_lba;
		dst->type = entry->type;
		dst->unique = entry->unique;
	}
}

static void init_record_ctx(struct record_ctx *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
	ctx->expected_self = ctx;
}

static void test_valid_table_and_slot_128(void)
{
	char *img = NULL;
	xasprintf(&img, "%s/valid_128.bin", tmp_dir);
	create_blank_gpt(img, TEST_DRIVE_SECTORS);

	add_test_partition(img, 1, 34, 100, &guid_chromeos_kernel, 1);
	add_test_partition(img, 3, 134, 200, &guid_chromeos_rootfs, 3);
	add_test_partition(img, 128, 334, 50, &guid_linux_data, 128);

	struct record_ctx ctx;
	init_record_ctx(&ctx);
	CgptReadTableParams params = {
		.drive_name = img,
		.callback = record_callback,
		.context = &ctx,
	};

	TEST_EQ(CgptReadTable(&params), CGPT_OK, "valid GPT with slot 128 succeeds");
	TEST_EQ(params.first_usable_lba, TEST_FIRST_USABLE_LBA, "first_usable_lba matches");
	TEST_EQ(params.last_usable_lba, TEST_LAST_USABLE_LBA, "last_usable_lba matches");
	TEST_EQ(params.number_of_entries, MAX_NUMBER_OF_ENTRIES, "number_of_entries == 128");
	TEST_EQ(ctx.context_mismatch, 0, "callback context matches");
	TEST_EQ(ctx.count, 3, "three active partitions reported");

	TEST_EQ(ctx.entries[0].partition, 1, "first callback partition is 1");
	TEST_EQ(ctx.entries[0].starting_lba, 34, "slot 1 starting_lba");
	TEST_EQ(ctx.entries[0].ending_lba, 133, "slot 1 ending_lba");
	TEST_TRUE(GuidEqual(&ctx.entries[0].type, &guid_chromeos_kernel), "slot 1 type");

	TEST_EQ(ctx.entries[1].partition, 3, "second callback partition is 3");
	TEST_EQ(ctx.entries[1].starting_lba, 134, "slot 3 starting_lba");
	TEST_EQ(ctx.entries[1].ending_lba, 333, "slot 3 ending_lba");
	TEST_TRUE(GuidEqual(&ctx.entries[1].type, &guid_chromeos_rootfs), "slot 3 type");

	TEST_EQ(ctx.entries[2].partition, 128, "third callback partition is 128");
	TEST_EQ(ctx.entries[2].starting_lba, 334, "slot 128 starting_lba");
	TEST_EQ(ctx.entries[2].ending_lba, 383, "slot 128 ending_lba");
	TEST_TRUE(GuidEqual(&ctx.entries[2].type, &guid_linux_data), "slot 128 type");

	unlink(img);
	free(img);
}

static void test_null_callback_metadata_only(void)
{
	char *img = NULL;
	xasprintf(&img, "%s/null_cb.bin", tmp_dir);
	create_blank_gpt(img, TEST_DRIVE_SECTORS);
	add_test_partition(img, 1, 34, 100, &guid_chromeos_kernel, 10);

	CgptReadTableParams params = {
		.drive_name = img,
		.callback = NULL,
		.context = NULL,
	};

	TEST_EQ(CgptReadTable(&params), CGPT_OK, "NULL callback succeeds");
	TEST_EQ(params.first_usable_lba, TEST_FIRST_USABLE_LBA,
		"NULL callback populates first_usable_lba");
	TEST_EQ(params.last_usable_lba, TEST_LAST_USABLE_LBA,
		"NULL callback populates last_usable_lba");
	TEST_EQ(params.number_of_entries, MAX_NUMBER_OF_ENTRIES,
		"NULL callback populates number_of_entries");

	unlink(img);
	free(img);
}

static void test_unused_slot_with_stale_lbas_skipped(void)
{
	char *img = NULL;
	xasprintf(&img, "%s/stale_unused.bin", tmp_dir);
	create_blank_gpt(img, TEST_DRIVE_SECTORS);
	add_test_partition(img, 1, 34, 100, &guid_chromeos_kernel, 20);

	int fd = open(img, O_RDWR);
	if (fd < 0)
		die("Failed to open %s\n", img);

	GptHeader primary_hdr, secondary_hdr;
	GptEntry entries[MAX_NUMBER_OF_ENTRIES];
	read_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	read_bytes_at(fd, 2 * TEST_SECTOR_BYTES, entries, sizeof(entries));
	read_bytes_at(fd, (TEST_DRIVE_SECTORS - 1) * TEST_SECTOR_BYTES, &secondary_hdr,
		      sizeof(secondary_hdr));

	/* Leave slot 2 type zeroed (unused), but write stale non-zero LBAs. */
	entries[1].starting_lba = 500;
	entries[1].ending_lba = 600;
	recompute_gpt_crcs(&primary_hdr, entries);
	recompute_gpt_crcs(&secondary_hdr, entries);

	write_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	write_bytes_at(fd, 2 * TEST_SECTOR_BYTES, entries, sizeof(entries));
	write_bytes_at(fd, (TEST_DRIVE_SECTORS - 1 - TEST_ENTRIES_SECTORS) * TEST_SECTOR_BYTES,
		       entries, sizeof(entries));
	write_bytes_at(fd, (TEST_DRIVE_SECTORS - 1) * TEST_SECTOR_BYTES, &secondary_hdr,
		       sizeof(secondary_hdr));
	close(fd);

	struct record_ctx ctx;
	init_record_ctx(&ctx);
	CgptReadTableParams params = {
		.drive_name = img,
		.callback = record_callback,
		.context = &ctx,
	};

	TEST_EQ(CgptReadTable(&params), CGPT_OK, "unused slot with stale LBAs succeeds");
	TEST_EQ(ctx.count, 1, "unused slot with stale LBAs is skipped");
	TEST_EQ(ctx.entries[0].partition, 1, "only active partition 1 reported");

	unlink(img);
	free(img);
}

static void test_ignoreme_primary_reads_secondary(void)
{
	char *img = NULL;
	xasprintf(&img, "%s/ignoreme.bin", tmp_dir);
	create_blank_gpt(img, TEST_DRIVE_SECTORS);
	add_test_partition(img, 2, 40, 80, &guid_chromeos_kernel, 31);
	add_test_partition(img, 5, 200, 100, &guid_linux_data, 32);

	int fd = open(img, O_RDWR);
	if (fd < 0)
		die("Failed to open %s\n", img);

	/* Mark primary header as IGNOREME and wipe primary entries so only secondary has them.
	 */
	GptHeader primary_hdr;
	uint8_t zero_entries[GPT_ENTRIES_ALLOC_SIZE] = {0};
	read_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	memcpy(primary_hdr.signature, GPT_HEADER_SIGNATURE_IGNORED, GPT_HEADER_SIGNATURE_SIZE);
	write_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	write_bytes_at(fd, 2 * TEST_SECTOR_BYTES, zero_entries, sizeof(zero_entries));
	close(fd);

	struct record_ctx ctx;
	init_record_ctx(&ctx);
	CgptReadTableParams params = {
		.drive_name = img,
		.callback = record_callback,
		.context = &ctx,
	};

	TEST_EQ(CgptReadTable(&params), CGPT_OK, "IGNOREME primary falls back to secondary");
	TEST_EQ(params.first_usable_lba, TEST_FIRST_USABLE_LBA,
		"IGNOREME reports secondary first_usable_lba");
	TEST_EQ(params.last_usable_lba, TEST_LAST_USABLE_LBA,
		"IGNOREME reports secondary last_usable_lba");
	TEST_EQ(params.number_of_entries, MAX_NUMBER_OF_ENTRIES,
		"IGNOREME reports secondary number_of_entries");
	TEST_EQ(ctx.count, 2, "IGNOREME reports two secondary partitions");
	TEST_EQ(ctx.entries[0].partition, 2, "secondary partition 2 reported");
	TEST_EQ(ctx.entries[0].starting_lba, 40, "secondary partition 2 start");
	TEST_EQ(ctx.entries[0].ending_lba, 119, "secondary partition 2 end");
	TEST_EQ(ctx.entries[1].partition, 5, "secondary partition 5 reported");
	TEST_EQ(ctx.entries[1].starting_lba, 200, "secondary partition 5 start");
	TEST_EQ(ctx.entries[1].ending_lba, 299, "secondary partition 5 end");

	unlink(img);
	free(img);
}

static void test_corrupt_primary_non_ignoreme_fails(void)
{
	char *img = NULL;
	xasprintf(&img, "%s/corrupt_primary.bin", tmp_dir);
	create_blank_gpt(img, TEST_DRIVE_SECTORS);
	add_test_partition(img, 1, 34, 100, &guid_chromeos_kernel, 40);

	int fd = open(img, O_RDWR);
	if (fd < 0)
		die("Failed to open %s\n", img);

	GptHeader primary_hdr;
	read_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	primary_hdr.header_crc32 ^= 0x1;
	write_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	close(fd);

	struct record_ctx ctx;
	init_record_ctx(&ctx);
	CgptReadTableParams params = {
		.drive_name = img,
		.callback = record_callback,
		.context = &ctx,
		.first_usable_lba = 999,
		.last_usable_lba = 999,
		.number_of_entries = 999,
	};

	TEST_EQ(CgptReadTable(&params), CGPT_FAILED,
		"corrupt non-IGNOREME primary GPT fails closed");
	TEST_EQ(ctx.count, 0, "callback not invoked on corrupt GPT");
	TEST_EQ(params.first_usable_lba, 999, "outputs unchanged on failure");

	unlink(img);
	free(img);
}

static void test_error_paths_and_security_invariants(void)
{
	char *img = NULL;
	char *link_path = NULL;
	char *missing_path = NULL;

	xasprintf(&img, "%s/valid_for_err.bin", tmp_dir);
	xasprintf(&link_path, "%s/symlink_to_gpt.bin", tmp_dir);
	xasprintf(&missing_path, "%s/does_not_exist.bin", tmp_dir);

	create_blank_gpt(img, TEST_DRIVE_SECTORS);
	add_test_partition(img, 1, 34, 100, &guid_chromeos_kernel, 50);

	/* NULL params & NULL drive_name */
	TEST_EQ(CgptReadTable(NULL), CGPT_FAILED, "NULL params returns CGPT_FAILED");

	CgptReadTableParams null_drive = {
		.drive_name = NULL,
		.callback = record_callback,
	};
	TEST_EQ(CgptReadTable(&null_drive), CGPT_FAILED, "NULL drive_name returns CGPT_FAILED");

	/* Missing file */
	CgptReadTableParams missing_params = {
		.drive_name = missing_path,
	};
	TEST_EQ(CgptReadTable(&missing_params), CGPT_FAILED,
		"missing drive_name returns CGPT_FAILED");

	/* Symlink rejection (O_NOFOLLOW) */
	unlink(link_path);
	if (symlink(img, link_path) != 0)
		die("Failed to create symlink %s -> %s\n", link_path, img);

	struct record_ctx ctx;
	init_record_ctx(&ctx);
	CgptReadTableParams link_params = {
		.drive_name = link_path,
		.callback = record_callback,
		.context = &ctx,
	};
	TEST_EQ(CgptReadTable(&link_params), CGPT_FAILED,
		"symlink path rejected by O_NOFOLLOW");
	TEST_EQ(ctx.count, 0, "callback not invoked for symlink");
	unlink(link_path);

	/* Out-of-bounds last_usable_lba */
	int fd = open(img, O_RDWR);
	if (fd < 0)
		die("Failed to open %s\n", img);

	GptHeader primary_hdr, secondary_hdr;
	GptEntry entries[MAX_NUMBER_OF_ENTRIES];
	read_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	read_bytes_at(fd, 2 * TEST_SECTOR_BYTES, entries, sizeof(entries));
	read_bytes_at(fd, (TEST_DRIVE_SECTORS - 1) * TEST_SECTOR_BYTES, &secondary_hdr,
		      sizeof(secondary_hdr));

	primary_hdr.last_usable_lba = TEST_LAST_USABLE_LBA + 1;
	secondary_hdr.last_usable_lba = TEST_LAST_USABLE_LBA + 1;
	recompute_gpt_crcs(&primary_hdr, entries);
	recompute_gpt_crcs(&secondary_hdr, entries);

	write_bytes_at(fd, 1 * TEST_SECTOR_BYTES, &primary_hdr, sizeof(primary_hdr));
	write_bytes_at(fd, (TEST_DRIVE_SECTORS - 1) * TEST_SECTOR_BYTES, &secondary_hdr,
		       sizeof(secondary_hdr));
	close(fd);

	CgptReadTableParams oob_params = {
		.drive_name = img,
		.callback = record_callback,
		.context = &ctx,
	};
	TEST_EQ(CgptReadTable(&oob_params), CGPT_FAILED,
		"out-of-bounds last_usable_lba returns CGPT_FAILED");
	TEST_EQ(ctx.count, 0, "callback not invoked for out-of-bounds last_usable_lba");

	unlink(img);
	free(img);
	free(link_path);
	free(missing_path);
}

int main(void)
{
	tmp_dir = create_test_tmp_dir(ME);

	test_valid_table_and_slot_128();
	test_null_callback_metadata_only();
	test_unused_slot_with_stale_lbas_skipped();
	test_ignoreme_primary_reads_secondary();
	test_corrupt_primary_non_ignoreme_fails();
	test_error_paths_and_security_invariants();

	rmdir(tmp_dir);
	free((char *)tmp_dir);

	return gTestSuccess ? 0 : 255;
}
