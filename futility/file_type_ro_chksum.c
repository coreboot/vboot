/* Copyright 2026 The ChromiumOS Authors
 * Use of this source code is governed by a BSD-style license that can be
 * found in the LICENSE file.
 *
 * This file enables support in the EC (Zephyr) build system for including
 * a SHA256 checksum for a defined area within a binary. This feature is
 * necessary to ensure flash integrity of the RO section in scenarios where
 * secure boot is disabled, but an integrity check is still required.
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "2common.h"
#include "2rsa.h"
#include "2sha.h"
#include "2sysincludes.h"
#include "file_type.h"
#include "fmap.h"
#include "futility.h"
#include "futility_options.h"
#include "host_common.h"
#include "host_common21.h"
#include "host_key21.h"
#include "host_misc.h"
#include "host_signature21.h"
#include "util_misc.h"

/* macros to ensure consistency in name strings and avoid typos */
#define EC_RO_STR "EC_RO"
#define RO_CHECKSUM_STR "RO_CHECKSUM"

static bool fmap_area_in_bounds(const FmapAreaHeader *ah, uint32_t len)
{
	return ah && ah->area_offset <= len && ah->area_size <= len - ah->area_offset;
}

static const FmapAreaHeader *fmap_find_area_header(const uint8_t *buf, uint32_t len,
						   const FmapHeader *fmap, const char *name)
{
	const uint8_t *fmap_ptr = (const uint8_t *)fmap;
	uint32_t avail;
	const FmapAreaHeader *area_header;
	uint16_t i;

	if (!fmap || fmap_ptr < buf || fmap_ptr > buf + len)
		return NULL;

	avail = len - (uint32_t)(fmap_ptr - buf);
	if (avail < sizeof(FmapHeader) ||
	    fmap->fmap_nareas > (avail - sizeof(FmapHeader)) / sizeof(FmapAreaHeader))
		return NULL;

	area_header = (const FmapAreaHeader *)(fmap_ptr + sizeof(FmapHeader));
	for (i = 0; i < fmap->fmap_nareas; i++)
		if (!strncmp(area_header[i].area_name, name, FMAP_NAMELEN))
			return &area_header[i];

	return NULL;
}

/*
 * Check whether a buffer containing an FMAP header with len < fmap->fmap_size
 * is a valid extracted EC_RO section (len == EC_RO area_size with RO_CHECKSUM
 * at the end of EC_RO). This distinguishes extracted EC_RO blobs (e.g. from
 * `dump_fmap -x`) from truncated full firmware images.
 */
static bool is_extracted_ec_ro(const uint8_t *buf, uint32_t len, const FmapHeader *fmap,
			       uint32_t hash_size)
{
	const FmapAreaHeader *ec_ro = fmap_find_area_header(buf, len, fmap, EC_RO_STR);
	const FmapAreaHeader *chksum = fmap_find_area_header(buf, len, fmap, RO_CHECKSUM_STR);

	if (!ec_ro || !chksum)
		return false;

	if (len != ec_ro->area_size || ec_ro->area_size <= hash_size)
		return false;

	if (chksum->area_size != hash_size)
		return false;

	return chksum->area_offset >= ec_ro->area_offset &&
	       chksum->area_offset - ec_ro->area_offset == ec_ro->area_size - hash_size;
}

enum ro_chksum_image_type {
	RO_CHKSUM_PARTIAL,
	RO_CHKSUM_FULL_FMAP,
	RO_CHKSUM_TRUNCATED_FMAP,
};

/*
 * Classify an input buffer as a full FMAP image, a partial RO binary (raw or
 * extracted EC_RO), or a truncated FMAP image.
 */
static enum ro_chksum_image_type
classify_ro_chksum_image(uint8_t *buf, uint32_t len, uint32_t hash_size, FmapHeader **fmap_out)
{
	FmapHeader *fmap = fmap_find(buf, len);

	*fmap_out = NULL;
	if (!fmap)
		return RO_CHKSUM_PARTIAL;

	if (len >= fmap->fmap_size) {
		*fmap_out = fmap;
		return RO_CHKSUM_FULL_FMAP;
	}

	if (is_extracted_ec_ro(buf, len, fmap, hash_size))
		return RO_CHKSUM_PARTIAL;

	ERROR("Truncated FMAP image: file size (%u) < FMAP size (%u)\n", len, fmap->fmap_size);
	return RO_CHKSUM_TRUNCATED_FMAP;
}

static int find_fmap_ro_chksum_layout(uint8_t *buf, uint32_t len, FmapHeader *fmap,
				      uint32_t hash_size, uint8_t **chksum_ptr,
				      uint8_t **data_ptr, uint32_t *data_size)
{
	FmapAreaHeader *chksum_area = NULL;
	FmapAreaHeader *data_area = NULL;
	uint8_t *chksum;
	uint8_t *data;

	chksum = fmap_find_by_name(buf, len, fmap, RO_CHECKSUM_STR, &chksum_area);
	if (!chksum || !fmap_area_in_bounds(chksum_area, len)) {
		ERROR("No %s in FMAP.\n", RO_CHECKSUM_STR);
		return -1;
	}

	if (chksum_area->area_size != hash_size) {
		ERROR("%s area in FMAP has incorrect size=%u\n", RO_CHECKSUM_STR,
		      chksum_area->area_size);
		return -1;
	}

	data = fmap_find_by_name(buf, len, fmap, EC_RO_STR, &data_area);
	if (!data || !fmap_area_in_bounds(data_area, len)) {
		ERROR("No %s in FMAP.\n", EC_RO_STR);
		return -1;
	}

	/* RO_CHECKSUM must be the last hash_size bytes of EC_RO. */
	if (data_area->area_size <= hash_size) {
		ERROR("%s area in FMAP has no data to hash.\n", EC_RO_STR);
		return -1;
	}
	if (chksum != data + data_area->area_size - hash_size) {
		ERROR("%s must be at the end of %s\n", RO_CHECKSUM_STR, EC_RO_STR);
		return -1;
	}
	*data_size = data_area->area_size - hash_size;

	*chksum_ptr = chksum;
	*data_ptr = data;
	return 0;
}

static void show_chksum(const char *fname, const struct vb2_hash *hash,
			const struct vb2_hash *mismatch, uint32_t file_size)
{
	int i = 0;

	if (fname)
		printf("Name:              %s\n", fname);

	if (file_size)
		printf("  Size:            %d\n", file_size);

	printf("  Hash algorithm:  %s\n", VB2_SHA256_ALG_NAME);
	printf("  Hash digest:     ");
	for (i = 0; i < VB2_SHA256_DIGEST_SIZE; i++)
		printf("%02x", hash->sha256[i]);

	printf("\n");

	if (mismatch) {
		fprintf(stdout, "  Mismatched hash: ");
		for (i = 0; i < VB2_SHA256_DIGEST_SIZE; i++)
			printf("%02x", mismatch->sha256[i]);

		printf("\n");
	}
}

int ft_show_ro_chksum(const char *fname)
{
	const uint32_t hash_size = VB2_SHA256_DIGEST_SIZE;
	uint32_t data_size = 0;
	uint8_t *data = NULL;
	FmapHeader *fmap;
	int fd = -1;
	uint8_t *buf;
	uint32_t len;
	int rv = 1;
	struct vb2_hash hash;
	struct vb2_hash calc_hash;

	if (futil_open_and_map_file(fname, &fd, FILE_RO, &buf, &len))
		return 1;

	VB2_DEBUG("Open file %s of size 0x%08x (%d)\n", fname, len, len);

	if (len == hash_size) {
		/* Case 1: RO_CHKSUM file */
		memcpy(hash.sha256, buf, hash_size);
		show_chksum(fname, &hash, NULL, len);

		if (show_option.fv) {
			if (show_option.fv_size <= hash_size) {
				ERROR("FV file is too small (%" PRIu64 " <= %u)\n",
				      show_option.fv_size, hash_size);
				goto done;
			}
			data = show_option.fv;
			data_size = show_option.fv_size - hash_size;
		} else {
			/*
			 * If we have only the 32 byte hash/checksum,
			 * skip hash calculation and return success
			 */
			rv = 0;
			goto done;
		}
	} else {
		switch (classify_ro_chksum_image(buf, len, hash_size, &fmap)) {
		case RO_CHKSUM_FULL_FMAP: {
			/* Case 2: Full firmware image file */
			uint8_t *ro_chksum_fmap_ptr = NULL;

			VB2_DEBUG("Found an FMAP!\n");

			if (find_fmap_ro_chksum_layout(buf, len, fmap, hash_size,
						       &ro_chksum_fmap_ptr, &data, &data_size))
				goto done;

			memcpy(hash.sha256, ro_chksum_fmap_ptr, hash_size);
			break;
		}
		case RO_CHKSUM_PARTIAL:
			/* Case 3: Partial EC_RO file */
			if (len < hash_size) {
				ERROR("File is too small\n");
				goto done;
			}

			VB2_DEBUG("Looking for checksum at %#x\n", len - hash_size);
			memcpy(hash.sha256, buf + len - hash_size, hash_size);

			data = buf;
			data_size = len - hash_size;
			break;
		case RO_CHKSUM_TRUNCATED_FMAP:
			goto done;
		}
	}

	/* Now calculate and verify hash*/
	VB2_DEBUG("data_size = 0x%x\n", data_size);
	if (vb2_hash_calculate(false, data, data_size, VB2_HASH_SHA256, &calc_hash)) {
		ERROR("Failed to calculate hash\n");
		goto done;
	}

	if (memcmp(hash.sha256, calc_hash.sha256, hash_size)) {
		show_chksum(fname, &calc_hash, &hash, hash_size);
		ERROR("Invalid Hash found.\n");
		goto done;
	}

	show_chksum(fname, &hash, NULL, hash_size);

	printf("Hash verification succeeded.\n");
	rv = 0;
done:
	futil_unmap_and_close_file(fd, FILE_RO, buf, len);
	return rv;
}

int ft_sign_ro_chksum(const char *fname)
{
	const uint32_t hash_size = VB2_SHA256_DIGEST_SIZE;
	uint8_t *data; /* data to be signed */
	uint32_t r, data_size;
	int rv = 1;
	uint8_t *ro_chksum_fmap_ptr = NULL;
	FmapHeader *fmap = NULL;
	struct vb2_hash calc_hash;
	uint8_t *buf = NULL;
	uint32_t len;
	int fd = -1;

	if (futil_open_and_map_file(fname, &fd, FILE_MODE_SIGN(sign_option), &buf, &len))
		return 1;

	data = buf;

	VB2_DEBUG("Open file %s of size 0x%08x (%d)\n", fname, len, len);

	switch (classify_ro_chksum_image(buf, len, hash_size, &fmap)) {
	case RO_CHKSUM_FULL_FMAP:
		/* This looks like a full image. */
		VB2_DEBUG("Found an FMAP!\n");

		if (sign_option.data_size_specified) {
			ERROR("--data_size is not supported for full FMAP images\n");
			goto done;
		}

		if (find_fmap_ro_chksum_layout(buf, len, fmap, hash_size, &ro_chksum_fmap_ptr,
					       &data, &data_size))
			goto done;

		VB2_DEBUG("Checksum location at %#tx (%#x)\n", ro_chksum_fmap_ptr - buf,
			  hash_size);
		break;
	case RO_CHKSUM_PARTIAL:
		/*
		 * Partial RO portion (in-place or with a separate checksum
		 * OUTFILE).
		 */
		if (len <= hash_size) {
			ERROR("File is too small\n");
			goto done;
		}

		data_size = len - hash_size;
		if (sign_option.inout_file_count < 2)
			VB2_DEBUG("Checksum location at %#x\n", data_size);

		if (sign_option.data_size_specified) {
			if (!sign_option.data_size || sign_option.data_size > data_size) {
				ERROR("Invalid user specified data size (%u); must be "
				      "between 1 and %u\n",
				      sign_option.data_size, data_size);
				goto done;
			}
			data_size = sign_option.data_size;
		}
		break;
	case RO_CHKSUM_TRUNCATED_FMAP:
		goto done;
	}

	/* calculate the checksum */
	if (vb2_hash_calculate(false, data, data_size, VB2_HASH_SHA256, &calc_hash)) {
		ERROR("Failed to calculate hash\n");
		goto done;
	}
	show_chksum(sign_option.infile ? sign_option.infile : fname, &calc_hash, NULL,
		    data_size);

	if (fmap) {
		/*
		 * Write checksum into FMAP area. Note that if OUTFILE was
		 * provided, cmd_sign.c already copied INFILE to OUTFILE and
		 * passed OUTFILE as fname.
		 */
		VB2_DEBUG("Writing new hash to FMAP %s section\n", RO_CHECKSUM_STR);
		memcpy(ro_chksum_fmap_ptr, calc_hash.sha256, hash_size);
	} else if (sign_option.inout_file_count < 2) {
		/* Non-FMAP in-place write */
		VB2_DEBUG("Writing new hash to end of file\n");
		memcpy(buf + len - hash_size, calc_hash.sha256, hash_size);
	} else {
		/* Unmap before truncating/overwriting outfile */
		enum futil_file_err err =
			futil_unmap_and_close_file(fd, FILE_MODE_SIGN(sign_option), buf, len);
		buf = NULL;
		if (err == FILE_ERR_NONE || err == FILE_ERR_CLOSE)
			fd = -1;
		if (err != FILE_ERR_NONE)
			goto done;

		VB2_DEBUG("Write the hash to a new file: %s, size=%u\n", sign_option.outfile,
			  hash_size);
		r = vb2_write_file(sign_option.outfile, calc_hash.sha256, hash_size);

		if (r) {
			ERROR("Unable to write checksum (error 0x%08x)\n", r);
			goto done;
		}
	}

	/* Finally */
	rv = 0;

done:
	if (futil_unmap_and_close_file(fd, FILE_MODE_SIGN(sign_option), buf, len))
		rv = 1;

	return rv;
}

enum futil_file_type ft_recognize_ro_chksum(uint8_t *buf, uint32_t len)
{
	const uint8_t *data_ptr = NULL;

	FmapHeader *fmap = fmap_find(buf, len);
	if (fmap && len >= fmap->fmap_size) {
		/* This looks like a full image. */
		FmapAreaHeader *fmaparea = NULL;

		data_ptr = fmap_find_by_name(buf, len, fmap, RO_CHECKSUM_STR, &fmaparea);

		/* Verify that hash was found and of the expected size */
		if (!data_ptr || !fmap_area_in_bounds(fmaparea, len) ||
		    (fmaparea->area_size != VB2_SHA256_DIGEST_SIZE))
			return FILE_TYPE_UNKNOWN;

		/* Looks like an RO checksum file */
		return FILE_TYPE_RO_CHKSUM;
	}

	return FILE_TYPE_UNKNOWN;
}
