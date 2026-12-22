/* Copyright 2025 The ChromiumOS Authors
 * Use of this source code is governed by a BSD-style license that can be
 * found in the LICENSE file.
 */

#include "unit_tests.h"
#include "updater_utils.c"
#include "crossystem.h"
#include "vboot_struct.h"

#define IMAGE_MAIN	 GET_WORK_COPY_TEST_DATA_FILE_PATH("image.bin")
#define ARCHIVE		 GET_WORK_COPY_TEST_DATA_FILE_PATH("images.zip")
#define FILE_NONEXISTENT GET_WORK_COPY_TEST_DATA_FILE_PATH("nonexistent")
#define FILE_READONLY	 GET_WORK_COPY_TEST_DATA_FILE_PATH("read-only")
/* When a custom image needs to be created, it will be written to this file. It also acts as a
   temporary file. */
#define TARGET		 GET_WORK_COPY_TEST_DATA_FILE_PATH("target-file-temp.bin")

static int prepare_test_data(void)
{
	UNIT_TEST_BEGIN;

	UNIT_ASSERT(system("rm -rf " WORK_COPY_TEST_DATA_DIR) == 0);
	UNIT_ASSERT(system("mkdir -p " WORK_COPY_TEST_DATA_DIR) == 0);

	UNIT_ASSERT(futil_copy_file(GET_SOURCE_TEST_DATA_FILE_PATH("image-steelix.bin"),
				    IMAGE_MAIN) != -1);
	UNIT_ASSERT(futil_copy_file(GET_SOURCE_TEST_DATA_FILE_PATH("images.zip"), ARCHIVE) !=
		    -1);
	remove(FILE_NONEXISTENT);
	UNIT_ASSERT(system("touch " FILE_READONLY) == 0);
	UNIT_ASSERT(system("chmod 444 " FILE_READONLY) == 0);

unit_cleanup:
	UNIT_TEST_RETURN;
}

static enum unit_result create_image_missing_fmap(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	FmapAreaHeader *ah = NULL; /* Do not free. */

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);
	UNIT_ASSERT(image.fmap_header != NULL);
	UNIT_ASSERT(fmap_find_by_name(image.data, image.size, image.fmap_header, FMAP_RO_FMAP,
				      &ah) != NULL);
	memset(image.data + ah->area_offset, 0, ah->area_size);

	UNIT_ASSERT(vb2_write_file(TARGET, image.data, image.size) == VB2_SUCCESS);

unit_cleanup:
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result create_image_missing_ro_frid_in_fmap(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	FmapAreaHeader *ah = NULL; /* Do not free. */

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);
	UNIT_ASSERT(image.fmap_header != NULL);
	UNIT_ASSERT(fmap_find_by_name(image.data, image.size, image.fmap_header, FMAP_RO_FRID,
				      &ah) != NULL);
	ah->area_name[0] = '\0';

	UNIT_ASSERT(vb2_write_file(TARGET, image.data, image.size) == VB2_SUCCESS);

unit_cleanup:
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result create_image_missing_rw_fwid_in_fmap(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	FmapAreaHeader *ah = NULL; /* Do not free. */

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);
	UNIT_ASSERT(image.fmap_header != NULL);
	if (fmap_find_by_name(image.data, image.size, image.fmap_header, FMAP_RW_FWID_A, &ah) !=
	    NULL)
		ah->area_name[0] = '\0';
	if (fmap_find_by_name(image.data, image.size, image.fmap_header, FMAP_RW_FWID_B, &ah) !=
	    NULL)
		ah->area_name[0] = '\0';
	if (fmap_find_by_name(image.data, image.size, image.fmap_header, FMAP_RW_FWID, &ah) !=
	    NULL)
		ah->area_name[0] = '\0';

	UNIT_ASSERT(vb2_write_file(TARGET, image.data, image.size) == VB2_SUCCESS);

unit_cleanup:
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result copy_image(const char *path)
{
	UNIT_TEST_BEGIN;
	uint8_t *ptr = NULL;
	uint32_t size;

	UNIT_ASSERT(path != NULL);
	UNIT_ASSERT(vb2_read_file(path, &ptr, &size) == VB2_SUCCESS);
	UNIT_ASSERT(vb2_write_file(TARGET, ptr, size) == VB2_SUCCESS);

unit_cleanup:
	free(ptr);
	UNIT_TEST_RETURN;
}

static enum unit_result test_temp_file(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	struct tempfile head = {0};
	const char *file = create_temp_file(&head); /* Do not free. */

	TEST_PTR_NEQ(file, NULL, "Create temp file");

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);
	TEST_PTR_NEQ(get_firmware_image_temp_file(&image, &head), NULL,
		     "Get temp file for image");

unit_cleanup:
	remove_all_temp_files(&head);
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

/* Both `load_firmware_image` and `parse_firmware_image` are tested here.  */
static enum unit_result test_load_firmware_image(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	struct u_archive *archive = NULL;
	uint8_t *ref_ptr = NULL;
	uint32_t ref_size;

	UNIT_ASSERT(vb2_read_file(IMAGE_MAIN, &ref_ptr, &ref_size) == VB2_SUCCESS);

	TEST_EQ(load_firmware_image(&image, IMAGE_MAIN, NULL), 0, "Load normal image");
	TEST_EQ(ref_size == image.size, 1, "Verifying size");
	TEST_EQ(memcmp(ref_ptr, image.data, ref_size), 0, "Verifying data");
	TEST_PTR_NEQ(image.fmap_header, NULL, "Verifying FMAP");
	check_firmware_versions(&image);
	free_firmware_image(&image);

	TEST_EQ(load_firmware_image(&image, NULL, NULL), IMAGE_READ_FAILURE,
		"Load NULL filename");
	free_firmware_image(&image);

	TEST_EQ(load_firmware_image(&image, "", NULL), IMAGE_READ_FAILURE,
		"Load empty filename");
	free_firmware_image(&image);

	TEST_EQ(load_firmware_image(&image, FILE_NONEXISTENT, NULL), IMAGE_READ_FAILURE,
		"Load invalid file");
	free_firmware_image(&image);

	image = (struct firmware_image){0};
	archive = archive_open(ARCHIVE);
	UNIT_ASSERT(archive != NULL);

	TEST_EQ(load_firmware_image(&image, IMAGE_MAIN, archive), 0, "Load from archive");
	TEST_EQ(ref_size == image.size, 1, "Verifying size");
	TEST_EQ(memcmp(ref_ptr, image.data, ref_size), 0, "Verifying data");
	TEST_PTR_NEQ(image.fmap_header, NULL, "Verifying FMAP");
	check_firmware_versions(&image);
	free_firmware_image(&image);

	TEST_EQ(load_firmware_image(&image, FILE_NONEXISTENT, archive), IMAGE_READ_FAILURE,
		"Load invalid file from archive");
	free_firmware_image(&image);

unit_cleanup:
	archive_close(archive);
	free(ref_ptr);
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result test_parse_firmware_image(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};

	memset(&image, 0, sizeof(image));
	UNIT_ASSERT(vb2_read_file(IMAGE_MAIN, &image.data, &image.size) == VB2_SUCCESS);
	TEST_EQ(parse_firmware_image(&image), IMAGE_LOAD_SUCCESS,
		"Parse firmware image: valid");
	TEST_PTR_EQ(fmap_find(image.data, image.size), image.fmap_header, "Verifying FMAP");
	free_firmware_image(&image);
	image = (struct firmware_image){0};

	memset(&image, 0, sizeof(image));
	UNIT_ASSERT(create_image_missing_fmap());
	UNIT_ASSERT(vb2_read_file(TARGET, &image.data, &image.size) == VB2_SUCCESS);
	TEST_EQ(parse_firmware_image(&image), IMAGE_PARSE_FAILURE,
		"Parse firmware image: missing FMAP");
	free_firmware_image(&image);
	image = (struct firmware_image){0};

	memset(&image, 0, sizeof(image));
	UNIT_ASSERT(create_image_missing_ro_frid_in_fmap());
	UNIT_ASSERT(vb2_read_file(TARGET, &image.data, &image.size) == VB2_SUCCESS);
	TEST_EQ(parse_firmware_image(&image), IMAGE_PARSE_FAILURE,
		"Parse firmware image: missing RO_FRID");
	free_firmware_image(&image);
	image = (struct firmware_image){0};

	memset(&image, 0, sizeof(image));
	UNIT_ASSERT(create_image_missing_rw_fwid_in_fmap());
	UNIT_ASSERT(vb2_read_file(TARGET, &image.data, &image.size) == VB2_SUCCESS);
	TEST_EQ(parse_firmware_image(&image), IMAGE_PARSE_FAILURE,
		"Parse firmware image: missing RW_FWID");

unit_cleanup:
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result test_firmware_version(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	FmapAreaHeader *ah = NULL; /* Do not free. */
	char *version = NULL;

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);

	TEST_NEQ(load_firmware_version(&image, NULL, &version), 0,
		 "Load firmware version: NULL section");
	TEST_STR_EQ(version, "", "Verifying");
	free(version);
	version = NULL;

	TEST_NEQ(load_firmware_version(&image, "<invalid section>", &version), 0,
		 "Load firmware version: invalid section");
	TEST_STR_EQ(version, "", "Verifying");
	free(version);
	version = NULL;

	TEST_EQ(load_firmware_version(&image, FMAP_RO_FRID, &version), 0,
		"Load firmware version: valid");
	TEST_STR_NEQ(version, "", "Verifying");
	free(version);
	version = NULL;

	/* It would be difficult to overwrite the cbfs file without cbfstool (which is not
	   available on some boards...), so we just set the entire section to zero. */
	UNIT_ASSERT(fmap_find_by_name(image.data, image.size, image.fmap_header,
				      FMAP_RW_FW_MAIN_A, &ah) != NULL);
	memset(image.data + ah->area_offset, 0, ah->area_size);
	version = load_ecrw_version(&image, TARGET, FMAP_RW_FW_MAIN_A);
	TEST_STR_EQ(version, "", "Load ECRW version: invalid");

unit_cleanup:
	free(version);
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result test_reload_firmware_image(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);
	TEST_EQ(reload_firmware_image(IMAGE_MAIN, &image), 0, "Reload image");
	free_firmware_image(&image);

	TEST_EQ(reload_firmware_image(IMAGE_MAIN, &image), 0, "Reload unloaded image");

unit_cleanup:
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result test_system_firmware(void)
{
	UNIT_TEST_BEGIN;
	struct updater_config_arguments args = {0};
	struct updater_config *cfg = updater_new_config();
	const char *programmer = NULL; /* Do not free. */
	const char *regions[1] = {FMAP_RW_LEGACY};
	uint8_t *ptr = NULL; /* Do not free. */
	int value;
	uint64_t offset;

	TEST_PTR_NEQ(cfg, NULL, "Create updater config");

	args.use_flash = 1;
	args.image = (char *)IMAGE_MAIN;
	copy_image(IMAGE_MAIN);
	args.emulation = (char *)TARGET;

	TEST_EQ(updater_setup_config(cfg, &args), 0, "Set up config");
	cfg->quirks[QUIRK_EXTRA_RETRIES].value = 2;

	programmer = cfg->image_current.programmer;
	cfg->image_current.programmer = "<invalid programmer>";
	TEST_NEQ(load_system_firmware(cfg, &cfg->image_current), 0, "Invalid programmer");
	cfg->image_current.programmer = programmer;

	TEST_EQ(write_system_firmware(cfg, &cfg->image, NULL, 0), 0,
		"Write system firmware (entire)");
	TEST_EQ(load_system_firmware(cfg, &cfg->image_current), 0, "Load system firmware");
	TEST_TRUE(cfg->image.size == cfg->image_current.size, "Verifying size");
	TEST_EQ(memcmp(cfg->image.data, cfg->image_current.data, cfg->image.size), 0,
		"Verifying contents");

	/* Change one byte to verify that the data gets written. */
	ptr = fmap_find_by_name(cfg->image.data, cfg->image.size, cfg->image.fmap_header,
				FMAP_RW_LEGACY, NULL);
	ptr[0] ^= 255; /* This will change the first byte to a different value. */
	value = ptr[0];
	offset = ptr - cfg->image.data;
	TEST_EQ(write_system_firmware(cfg, &cfg->image, regions, ARRAY_SIZE(regions)), 0,
		"Write system firmware (partial)");
	UNIT_ASSERT(load_system_firmware(cfg, &cfg->image_current) == 0);
	TEST_EQ(cfg->image_current.data[offset], value, "Verifying written region");

	regions[0] = "<invalid region>";
	TEST_NEQ(write_system_firmware(cfg, &cfg->image, regions, ARRAY_SIZE(regions)), 0,
		 "Write invalid region");

unit_cleanup:
	updater_delete_config(cfg);
	UNIT_TEST_RETURN;
}

static enum unit_result test_programmer(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image1 = {0}, image2 = {0};
	UNIT_ASSERT(load_firmware_image(&image1, IMAGE_MAIN, NULL) == 0);
	UNIT_ASSERT(load_firmware_image(&image2, IMAGE_MAIN, NULL) == 0);

	image1.programmer = image2.programmer = "<same programmer>";
	TEST_EQ(is_the_same_programmer(&image1, &image2), 1, "Test programmer: same address");

	image2.programmer = strdup(image1.programmer);
	TEST_EQ(is_the_same_programmer(&image1, &image2), 1, "Test programmer: same value");

	image1.programmer = "<another programmer>";
	TEST_EQ(is_the_same_programmer(&image1, &image2), 0, "Test programmer: different");

	image1.programmer = NULL;
	TEST_EQ(is_the_same_programmer(&image1, &image2), 0,
		"Test programmer: different (NULL)");

	free((char *)image2.programmer);
	image2.programmer = NULL;
	TEST_EQ(is_the_same_programmer(&image1, &image2), 1, "Test programmer: same (NULL)");

unit_cleanup:
	free_firmware_image(&image1);
	free_firmware_image(&image2);
	UNIT_TEST_RETURN;
}

static enum unit_result test_firmware_sections(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	struct firmware_section section = {0};

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);

	TEST_EQ(find_firmware_section(&section, &image, "RO_FRID"), 0, "Find firmware section");
	TEST_EQ(firmware_section_exists(&image, "RO_FRID"), 1, "Firmware section exists");

	memset(image.data, 0, image.size);

	TEST_NEQ(find_firmware_section(&section, &image, "RO_FRID"), 0,
		 "Find missing firmware section");
	TEST_NEQ(firmware_section_exists(&image, "RO_FRID"), 1,
		 "Firmware section doesn't exist");

unit_cleanup:
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result test_preserve_firmware_section(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image_from = {0}, image_to = {0};
	FmapAreaHeader *ah = NULL; /* Do not free. */
	uint8_t *ptr = NULL;	   /* Do not free. */
	uint8_t *data = NULL, byte;

	UNIT_ASSERT(load_firmware_image(&image_from, IMAGE_MAIN, NULL) == 0);
	UNIT_ASSERT(load_firmware_image(&image_to, IMAGE_MAIN, NULL) == 0);

	TEST_EQ(preserve_firmware_section(&image_from, &image_to, FMAP_RW_LEGACY), 0,
		"Preserve section");
	TEST_EQ(memcmp(image_from.data, image_to.data, image_from.size), 0,
		"Verifying section");

	ptr = fmap_find_by_name(image_to.data, image_to.size, image_to.fmap_header,
				FMAP_RW_LEGACY, &ah);

	strcpy(ah->area_name, "<invalid name>");
	TEST_NEQ(preserve_firmware_section(&image_from, &image_to, FMAP_RW_LEGACY), 0,
		 "Preserve invalid section");

	/* Modify last byte to check that it doesn't get written because
	   preserve_firmware_section will truncate section. */
	strcpy(ah->area_name, FMAP_RW_LEGACY);
	byte = *(ptr + ah->area_size - 1); /* Last byte. */
	/* A different byte to write. Should not be written. */
	image_from.data[ah->area_offset + ah->area_size - 1] = 255 ^ byte;
	ah->area_size--;
	TEST_EQ(preserve_firmware_section(&image_from, &image_to, FMAP_RW_LEGACY), 0,
		"Preserve section (truncated)");
	TEST_EQ(*(ptr + ah->area_size), byte, "Verifying truncated section");
	ah->area_size++;

	UNIT_ASSERT(reload_firmware_image(IMAGE_MAIN, &image_to) == 0);
	ptr = fmap_find_by_name(image_to.data, image_to.size, image_to.fmap_header,
				FMAP_RW_LEGACY, &ah);
	data = (uint8_t *)malloc(ah->area_size);
	memcpy(data, ptr, ah->area_size);
	for (int i = 0; i < ah->area_size; i++)
		data[i] ^= 255; /* Some different data. */

	TEST_NEQ(overwrite_section(&image_to, "<invalid section>", 0, ah->area_size, data), 0,
		 "Overwrite missing section");

	TEST_NEQ(overwrite_section(&image_to, FMAP_RW_LEGACY, 0, ah->area_size + 1, data), 0,
		 "Overwrite section and beyond");

	TEST_EQ(overwrite_section(&image_to, FMAP_RW_LEGACY, 0, ah->area_size, ptr), 0,
		"Overwrite section with same data");

	TEST_EQ(overwrite_section(&image_to, FMAP_RW_LEGACY, 0, ah->area_size, data), 0,
		"Overwrite section");
	TEST_EQ(memcmp(ptr, data, ah->area_size), 0, "Verifying section");

	TEST_NEQ(erase_firmware_section(&image_to, "<invalid section>"), 0,
		 "Erase missing section");
	TEST_EQ(erase_firmware_section(&image_to, FMAP_RW_LEGACY), 0, "Erase section");
	memset(data, 0xff, ah->area_size);
	TEST_EQ(memcmp(ptr, data, ah->area_size), 0, "Verifying section");

unit_cleanup:
	free(data);
	free_firmware_image(&image_from);
	free_firmware_image(&image_to);
	UNIT_TEST_RETURN;
}

static enum unit_result test_gbb(void)
{
	UNIT_TEST_BEGIN;
	struct firmware_image image = {0};
	FmapAreaHeader *ah = NULL; /* Do not free */
	uint8_t *ptr = NULL;	   /* Do not free */

	UNIT_ASSERT(load_firmware_image(&image, IMAGE_MAIN, NULL) == 0);

	TEST_PTR_NEQ(get_firmware_rootkey_hash(&image), NULL, "Get firmware rootkey hash");
	TEST_PTR_NEQ(find_gbb(&image), NULL, "Find GBB");

	ptr = fmap_find_by_name(image.data, image.size, image.fmap_header, "GBB", &ah);

	strcpy(ah->area_name, "<invalid name>");
	TEST_PTR_EQ(get_firmware_rootkey_hash(&image), NULL,
		    "Get firmware rootkey hash from missing GBB");
	TEST_PTR_EQ(find_gbb(&image), NULL, "Find missing GBB");

	strcpy(ah->area_name, "GBB");
	memset(ptr, 0, ah->area_size);
	TEST_PTR_EQ(get_firmware_rootkey_hash(&image), NULL,
		    "Get firmware rootkey hash from invalid GBB");
	TEST_PTR_EQ(find_gbb(&image), NULL, "Find invalid GBB");

unit_cleanup:
	free_firmware_image(&image);
	UNIT_TEST_RETURN;
}

static enum unit_result test_misc(void)
{
	UNIT_TEST_BEGIN;
	char message_buf[4096];
	char *s = NULL, *res_shell = NULL;
	const char *pattern = NULL, *res = NULL; /* Do not free. */
	struct updater_config_arguments args = {0};
	struct updater_config *cfg = NULL;
	struct dut_property *prop = NULL; /* Do not free. */
	char *model = NULL;

	s = strdup("hello \n \t ");
	pattern = NULL;
	res = "hello";
	strip_string(s, pattern);
	TEST_EQ(strcmp(s, res), 0, "Strip: NULL pattern");
	free(s);

	s = strdup("helloABC");
	pattern = "ABC";
	res = "hello";
	strip_string(s, pattern);
	TEST_EQ(strcmp(s, res), 0, "Strip: entire");
	free(s);

	s = strdup("helloABC");
	pattern = "AC";
	res = "helloAB";
	strip_string(s, pattern);
	TEST_EQ(strcmp(s, res), 0, "Strip: partial");
	free(s);

	s = strdup("helloABC");
	pattern = "B";
	res = "helloABC";
	strip_string(s, pattern);
	TEST_EQ(strcmp(s, res), 0, "Strip: no effect");
	free(s);

	TEST_NEQ(save_file_from_stdin(FILE_READONLY), 0, "Save file from stdin: readonly");

	cfg = updater_new_config();
	s = NULL;
	UNIT_ASSERT(cfg != NULL);
	UNIT_ASSERT(updater_setup_config(cfg, &args) == 0);
	UNIT_ASSERT(load_firmware_image(&cfg->image, IMAGE_MAIN, NULL) == 0);

	/* Test uninitialized and initialized. */
	prop = &cfg->dut_properties[DUT_PROP_WP_HW];
	prop->initialized = 0;
	prop = &cfg->dut_properties[DUT_PROP_WP_SW_AP];
	prop->initialized = 1;
	prop->value = 0;
	TEST_EQ(is_ap_write_protection_enabled(cfg), 0,
		"Check AP write protection HW=uninitialized SW=0");

	/* Test all initialized cases. */
	for (int mask = 0; mask < 4; mask++) {
		prop = &cfg->dut_properties[DUT_PROP_WP_HW];
		prop->initialized = 1;
		prop->value = mask & 1;
		prop = &cfg->dut_properties[DUT_PROP_WP_SW_AP];
		prop->initialized = 1;
		prop->value = !!(mask & 2);
		snprintf(message_buf, sizeof(message_buf),
			 "Check AP write protection HW=%d, SW=%d", mask & 1, !!(mask & 2));
		TEST_EQ(is_ap_write_protection_enabled(cfg), mask == 3, message_buf);
	}

	/* Test uninitialized and initialized. */
	prop = &cfg->dut_properties[DUT_PROP_WP_HW];
	prop->initialized = 0;
	prop = &cfg->dut_properties[DUT_PROP_WP_SW_EC];
	prop->initialized = 1;
	prop->value = 0;
	TEST_EQ(is_ec_write_protection_enabled(cfg), 0,
		"Check EC write protection HW=uninitialized SW=0");

	/* Test all initialized cases. */
	for (int mask = 0; mask < 4; mask++) {
		prop = &cfg->dut_properties[DUT_PROP_WP_HW];
		prop->initialized = 1;
		prop->value = mask & 1;
		prop = &cfg->dut_properties[DUT_PROP_WP_SW_EC];
		prop->initialized = 1;
		prop->value = !!(mask & 2);
		snprintf(message_buf, sizeof(message_buf),
			 "Check EC write protection HW=%d, SW=%d", mask & 1, !!(mask & 2));
		TEST_EQ(is_ec_write_protection_enabled(cfg), mask == 3, message_buf);
	}

	updater_delete_config(cfg);
	cfg = NULL;

	const char *const argv_echo[] = {"echo", "test", NULL};
	res_shell = host_exec_output(argv_echo);
	TEST_STR_EQ(res_shell, "test", "Host exec output: echo");
	free(res_shell);

	const char *const argv_empty[] = {"true", NULL};
	res_shell = host_exec_output(argv_empty);
	TEST_STR_EQ(res_shell, "", "Host exec output: empty");
	free(res_shell);

	const char *const argv_spaces[] = {
		"echo", "hello world; test 'quoted' $VAR", NULL
	};
	res_shell = host_exec_output(argv_spaces);
	TEST_STR_EQ(res_shell, "hello world; test 'quoted' $VAR",
		    "Host exec output: special chars");
	free(res_shell);

	const char *const argv_invalid[] = {")certainly_not_a_valid_thing", NULL};
	res_shell = host_exec_output(argv_invalid);
	TEST_PTR_EQ(res_shell, NULL, "Host exec output: invalid command");
	free(res_shell);

	model = get_model_from_frid("some.frid");
	TEST_STR_EQ(model, "some", "Get model from frid: valid");
	free(model);

	model = get_model_from_frid("somefrid");
	TEST_PTR_EQ(model, NULL, "Get model from frid: no dot");

	res_shell = NULL;
	model = NULL;

unit_cleanup:
	free(model);
	free(res_shell);
	if (cfg)
		updater_delete_config(cfg);
	UNIT_TEST_RETURN;
}

static bool mock_dut_props;
static int mock_vdat_flags;
static const char *mock_ecfw_act;

int dut_get_property_int(const char *key, struct updater_config *cfg)
{
	if (cfg->dut_is_remote)
		return -1;
	if (mock_dut_props) {
		if (strcmp(key, "vdat_flags") == 0)
			return mock_vdat_flags;
		return -1;
	}
	return VbGetSystemPropertyInt(key);
}

int dut_get_property_string(const char *key, char *dest, size_t size,
			    struct updater_config *cfg)
{
	if (cfg->dut_is_remote)
		return -1;
	if (mock_dut_props) {
		if (strcmp(key, "ecfw_act") == 0 && mock_ecfw_act) {
			strncpy(dest, mock_ecfw_act, size);
			dest[size - 1] = '\0';
			return 0;
		}
		return -1;
	}
	return VbGetSystemPropertyString(key, dest, size);
}

static enum unit_result test_ec_partial_recovery(void)
{
	UNIT_TEST_BEGIN;
	struct updater_config *cfg = updater_new_config();
	struct vb2_gbb_header *gbb = NULL; /* Do not free. */
	FmapAreaHeader *ah = NULL;	   /* Do not free. */

	mock_dut_props = true;
	UNIT_ASSERT(cfg != NULL);
	TEST_EQ(get_config_quirk(QUIRK_EC_PARTIAL_RECOVERY, cfg), 1,
		"Default ec_partial_recovery quirk is enabled");

	UNIT_ASSERT(load_firmware_image(&cfg->image, IMAGE_MAIN, NULL) == 0);
	UNIT_ASSERT(load_firmware_image(&cfg->ec_image, IMAGE_MAIN, NULL) == 0);

	mock_vdat_flags = VBSD_EC_SOFTWARE_SYNC;
	mock_ecfw_act = "RW";
	TEST_EQ(cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].apply(cfg), EC_RECOVERY_RO,
		"EC partial recovery: EC in RW with software sync enabled -> WP_RO only");

	mock_ecfw_act = "RO";
	TEST_EQ(cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].apply(cfg), EC_RECOVERY_FULL,
		"EC partial recovery: EC in RO -> full update");

	mock_ecfw_act = "RW";
	mock_vdat_flags = 0;
	TEST_EQ(cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].apply(cfg), EC_RECOVERY_FULL,
		"EC partial recovery: software sync not enabled -> full update");

	mock_vdat_flags = -1;
	TEST_EQ(cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].apply(cfg), EC_RECOVERY_FULL,
		"EC partial recovery: unknown vdat_flags -> full update");

	mock_vdat_flags = VBSD_EC_SOFTWARE_SYNC;
	gbb = (struct vb2_gbb_header *)find_gbb(&cfg->image);
	UNIT_ASSERT(gbb != NULL);
	gbb->flags |= VB2_GBB_FLAG_DISABLE_EC_SOFTWARE_SYNC;
	TEST_EQ(cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].apply(cfg), EC_RECOVERY_FULL,
		"EC partial recovery: GBB disables software sync -> full update");
	gbb->flags &= ~VB2_GBB_FLAG_DISABLE_EC_SOFTWARE_SYNC;

	cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].value = 0;
	TEST_EQ(cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].apply(cfg), EC_RECOVERY_FULL,
		"EC partial recovery: quirk disabled (=0) -> full update");
	cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].value = 1;

	UNIT_ASSERT(fmap_find_by_name(cfg->ec_image.data, cfg->ec_image.size,
				      cfg->ec_image.fmap_header, "WP_RO", &ah) != NULL);
	ah->area_name[0] = '\0';
	TEST_EQ(cfg->quirks[QUIRK_EC_PARTIAL_RECOVERY].apply(cfg), EC_RECOVERY_FULL,
		"EC partial recovery: missing WP_RO section -> full update");

unit_cleanup:
	mock_dut_props = false;
	if (cfg)
		updater_delete_config(cfg);
	UNIT_TEST_RETURN;
}

static enum unit_result test_flash_arg_verify_and_diff_image(void)
{
	UNIT_TEST_BEGIN;
	struct updater_config *cfg = NULL;
	const char *orig_servod_port = getenv(ENV_SERVOD_PORT);
	char *saved_servod_port = NULL;
	bool restore_servod_port = false;

	if (orig_servod_port) {
		saved_servod_port = strdup(orig_servod_port);
		UNIT_ASSERT(saved_servod_port != NULL);
	}

	const struct {
		const char *desc;
		int opt;
		char *optval;
		int fast_update;
		int want_use_diff_image;
		int want_do_verify;
	} cases[] = {
		{
			.desc = "default config",
			.want_use_diff_image = 0,
			.want_do_verify = 1,
		},
		{
			.desc = "--servo",
			.opt = OPT_SERVO,
			.want_use_diff_image = 1,
			.want_do_verify = 1,
		},
		{
			.desc = "--servo_port",
			.opt = OPT_SERVO_PORT,
			.optval = (char *)"12345",
			.want_use_diff_image = 1,
			.want_do_verify = 1,
		},
		{
			.desc = "--ccd_without_servod",
			.opt = OPT_CCD,
			.want_use_diff_image = 1,
			.want_do_verify = 1,
		},
		{
			.desc = "--fast",
			.fast_update = 1,
			.want_use_diff_image = 1,
			.want_do_verify = 0,
		},
		{
			.desc = "--servo --fast",
			.opt = OPT_SERVO,
			.fast_update = 1,
			.want_use_diff_image = 1,
			.want_do_verify = 0,
		},
		{
			.desc = "--servo_port --fast",
			.opt = OPT_SERVO_PORT,
			.optval = (char *)"12345",
			.fast_update = 1,
			.want_use_diff_image = 1,
			.want_do_verify = 0,
		},
		{
			.desc = "--ccd_without_servod --fast",
			.opt = OPT_CCD,
			.fast_update = 1,
			.want_use_diff_image = 1,
			.want_do_verify = 0,
		},
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct updater_config_arguments args = {
			.fast_update = cases[i].fast_update,
		};

		if (cases[i].opt) {
			if (cases[i].opt == OPT_SERVO_PORT) {
				restore_servod_port = true;
				unsetenv(ENV_SERVOD_PORT);
			}
			TEST_EQ(handle_flash_argument(&args, cases[i].opt,
						      cases[i].optval),
				1, cases[i].desc);
			TEST_EQ(args.fast_update, cases[i].fast_update,
				cases[i].desc);
			TEST_TRUE(args.use_diff_image, cases[i].desc);
			if (cases[i].opt == OPT_SERVO_PORT) {
				const char *port = getenv(ENV_SERVOD_PORT);
				TEST_TRUE(port && !strcmp(port, cases[i].optval),
					  "--servo_port sets ENV_SERVOD_PORT");
			}
		}

		cfg = updater_new_config();
		UNIT_ASSERT(cfg != NULL);
		TEST_EQ(updater_setup_config(cfg, &args), 0, cases[i].desc);
		TEST_EQ(cfg->use_diff_image, cases[i].want_use_diff_image,
			cases[i].desc);
		TEST_EQ(cfg->do_verify, cases[i].want_do_verify,
			cases[i].desc);
		updater_delete_config(cfg);
		cfg = NULL;
	}

unit_cleanup:
	if (restore_servod_port) {
		if (saved_servod_port)
			setenv(ENV_SERVOD_PORT, saved_servod_port, 1);
		else
			unsetenv(ENV_SERVOD_PORT);
	}
	free(saved_servod_port);
	if (cfg)
		updater_delete_config(cfg);
	UNIT_TEST_RETURN;
}

static enum unit_result test_no_verify_quirk(void)
{
	UNIT_TEST_BEGIN;
	struct updater_config *cfg = updater_new_config();

	UNIT_ASSERT(cfg != NULL);
	cfg->dut_is_remote = false;
	TEST_EQ(cfg->quirks[QUIRK_NO_VERIFY].apply(cfg), 0,
		"no_verify quirk: local DUT -> apply succeeds");
	TEST_EQ(cfg->do_verify, 0,
		"no_verify quirk: local DUT -> verification disabled");

	cfg->do_verify = 1;
	cfg->dut_is_remote = true;
	TEST_EQ(cfg->quirks[QUIRK_NO_VERIFY].apply(cfg), 0,
		"no_verify quirk: remote DUT -> apply succeeds");
	TEST_EQ(cfg->do_verify, 1,
		"no_verify quirk: remote DUT -> verification kept");

	cfg->do_verify = 0;
	TEST_EQ(cfg->quirks[QUIRK_NO_VERIFY].apply(cfg), 0,
		"no_verify quirk: already disabled -> apply succeeds");
	TEST_EQ(cfg->do_verify, 0,
		"no_verify quirk: already disabled -> stays disabled");

unit_cleanup:
	if (cfg)
		updater_delete_config(cfg);
	UNIT_TEST_RETURN;
}

int main(int argc, char *argv[])
{
	if (prepare_test_data() == UNIT_FAIL) {
		ERROR("Failed to prepare data.\n");
		return 1;
	}

	test_temp_file();
	test_load_firmware_image();
	test_parse_firmware_image();
	test_firmware_version();
	test_reload_firmware_image();
	test_system_firmware();
	test_programmer();
	test_firmware_sections();
	test_preserve_firmware_section();
	test_gbb();
	test_misc();
	test_ec_partial_recovery();
	test_flash_arg_verify_and_diff_image();
	test_no_verify_quirk();

	return !gTestSuccess;
}
