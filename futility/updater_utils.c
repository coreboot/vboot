/* Copyright 2019 The ChromiumOS Authors
 * Use of this source code is governed by a BSD-style license that can be
 * found in the LICENSE file.
 *
 * The utility functions for firmware updater.
 */

#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <string.h>
#include <unistd.h>
#if defined (__FreeBSD__) || defined(__OpenBSD__)
#include <sys/wait.h>
#endif

#include "2common.h"
#include "cbfstool.h"
#include "host_misc.h"
#include "subprocess.h"
#include "util_misc.h"
#include "updater.h"

#define COMMAND_BUFFER_SIZE 256

test_mockable
void strip_string(char *s, const char *pattern)
{
	int len;
	assert(s);

	len = strlen(s);
	while (len-- > 0) {
		if (pattern) {
			if (!strchr(pattern, s[len]))
				break;
		} else {
			if (!isascii(s[len]) || !isspace(s[len]))
				break;
		}
		s[len] = '\0';
	}
}

test_mockable
int save_file_from_stdin(const char *output)
{
	FILE *in = stdin, *out = fopen(output, "wb");
	char buffer[4096];
	size_t sz;

	assert(in);
	if (!out)
		return -1;

	while (!feof(in)) {
		sz = fread(buffer, 1, sizeof(buffer), in);
		if (fwrite(buffer, 1, sz, out) != sz) {
			fclose(out);
			return -1;
		}
	}
	fclose(out);
	return 0;
}

/*
 * Loads the firmware information from an FMAP section in loaded firmware image.
 * The section should only contain ASCIIZ string as firmware version.
 * Returns 0 if a non-empty version string is stored in *version, otherwise -1.
 */
static int load_firmware_version(struct firmware_image *image,
				 const char *section_name,
				 char **version)
{
	struct firmware_section fwid;
	int len = 0;

	/*
	 * section_name is NULL when parsing the RW versions on a non-vboot
	 * image (and already warned in load_firmware_image). We still need to
	 * initialize *version with empty string.
	 */
	if (section_name) {
		find_firmware_section(&fwid, image, section_name);
		if (fwid.size)
			len = fwid.size;
		else
			WARN("No valid section '%s', missing version info.\n",
			     section_name);
	}

	if (!len) {
		*version = strdup("");
		return -1;
	}

	/*
	 * For 'system current' images, the version string may contain
	 * invalid characters that we do want to strip.
	 */
	*version = strndup((const char *)fwid.data, len);
	strip_string(*version, "\xff");
	return 0;
}

static bool has_printable_ecrw_version(const struct firmware_image *image)
{
	/*
	 * Wilco family (sarien & drallion) has binary ecrw version which may
	 * contain non-printable characters. Those images can be identified by
	 * checking if the DIAG_NVRAM FMAP section exists or not.
	 */
	return !firmware_section_exists(image, FMAP_RW_DIAG_NVRAM);
}

/*
 * Loads the version of "ecrw" CBFS file within `section_name` of `image_file`.
 * Returns the version string on success; otherwise an empty string.
 */
static char *load_ecrw_version(const struct firmware_image *image,
			       const char *image_file,
			       const char *section_name)
{
	char *version = NULL;
	struct tempfile tempfile_head = {0};

	/* EC image or older AP images may not have the section. */
	if (!firmware_section_exists(image, section_name))
		goto done;

	if (!has_printable_ecrw_version(image))
		goto done;

	const char *ecrw_version_file = create_temp_file(&tempfile_head);
	if (!ecrw_version_file)
		goto done;

	/* "ecrw.version" doesn't exist in old images. */
	const char *ecrw_version_name = "ecrw.version";
	if (!cbfstool_file_exists(image_file, section_name, ecrw_version_name))
		goto done;

	if (cbfstool_extract(image_file, section_name, ecrw_version_name,
			     ecrw_version_file)) {
		ERROR("Failed to extract %s from %s\n",
		      ecrw_version_name, section_name);
		goto done;
	}

	uint8_t *data;
	uint32_t size;
	if (vb2_read_file(ecrw_version_file, &data, &size) != VB2_SUCCESS)
		goto done;

	version = strndup((const char *)data, size);

done:
	if (!version)
		version = strdup("");
	remove_all_temp_files(&tempfile_head);
	return version;
}

/* Loads the version of "ecrw" CBFS file for FW_MAIN_A and FW_MAIN_B. */
static void load_ecrw_versions(struct firmware_image *image)
{
	struct tempfile tempfile_head = {0};
	const char *image_file = get_firmware_image_temp_file(
			image, &tempfile_head);

	if (image_file) {
		image->ecrw_version_a = load_ecrw_version(
				image, image_file, FMAP_RW_FW_MAIN_A);
		image->ecrw_version_b = load_ecrw_version(
				image, image_file, FMAP_RW_FW_MAIN_B);
	}

	remove_all_temp_files(&tempfile_head);
}

/*
 * Fills in the other fields of image using image->data.
 * Returns IMAGE_LOAD_SUCCESS or IMAGE_PARSE_FAILURE.
 */
static int parse_firmware_image(struct firmware_image *image)
{
	int ret = IMAGE_LOAD_SUCCESS;
	const char *section_a = NULL, *section_b = NULL;

	VB2_DEBUG("Image size: %d\n", image->size);
	assert(image->data);

	image->fmap_header = fmap_find(image->data, image->size);

	if (!image->fmap_header) {
		ERROR("Invalid image file (missing FMAP): %s\n", image->file_name);
		ret = IMAGE_PARSE_FAILURE;
	}

	if (load_firmware_version(image, FMAP_RO_FRID, &image->ro_version))
		ret = IMAGE_PARSE_FAILURE;

	if (firmware_section_exists(image, FMAP_RW_FWID_A)) {
		section_a = FMAP_RW_FWID_A;
		section_b = FMAP_RW_FWID_B;
	} else if (firmware_section_exists(image, FMAP_RW_FWID)) {
		section_a = FMAP_RW_FWID;
		section_b = FMAP_RW_FWID;
	} else if (!ret) {
		ERROR("Unsupported VBoot firmware (no RW ID): %s\n", image->file_name);
		ret = IMAGE_PARSE_FAILURE;
	}

	/*
	 * Load and initialize both RW A and B sections.
	 * Note some unit tests will create only RW A.
	 */
	load_firmware_version(image, section_a, &image->rw_version_a);
	load_firmware_version(image, section_b, &image->rw_version_b);

	load_ecrw_versions(image);

	return ret;
}

test_mockable
int load_firmware_image(struct firmware_image *image, const char *file_name,
			struct u_archive *archive)
{
	if (!file_name || !file_name[0]) {
		ERROR("No file name given\n");
		return IMAGE_READ_FAILURE;
	}

	VB2_DEBUG("Load image file from %s...\n", file_name);

	if (!archive_has_entry(archive, file_name)) {
		ERROR("Does not exist: %s\n", file_name);
		return IMAGE_READ_FAILURE;
	}
	if (archive_read_file(archive, file_name, &image->data, &image->size,
			      NULL) != VB2_SUCCESS) {
		ERROR("Failed to load %s\n", file_name);
		return IMAGE_READ_FAILURE;
	}

	image->file_name = strdup(file_name);

	return parse_firmware_image(image);
}

test_mockable
void check_firmware_versions(const struct firmware_image *image)
{
	if (strcmp(image->rw_version_a, image->rw_version_b))
		WARN("Different versions in %s (%s) and %s (%s).\n",
		     FMAP_RW_FWID_A, image->rw_version_a,
		     FMAP_RW_FWID_B, image->rw_version_b);
	if (image->ecrw_version_a && image->ecrw_version_b &&
	    strcmp(image->ecrw_version_a, image->ecrw_version_b))
		WARN("Different ecrw versions in %s (%s) and %s (%s).\n",
		     FMAP_RW_FW_MAIN_A, image->ecrw_version_a,
		     FMAP_RW_FW_MAIN_B, image->ecrw_version_b);
}

test_mockable
const char *get_firmware_image_temp_file(const struct firmware_image *image,
					 struct tempfile *tempfiles)
{
	const char *tmp_path = create_temp_file(tempfiles);
	if (!tmp_path)
		return NULL;

	if (vb2_write_file(tmp_path, image->data, image->size) != VB2_SUCCESS) {
		ERROR("Failed writing %s firmware image (%u bytes) to %s.\n",
		      image->programmer ? image->programmer : "temp",
		      image->size, tmp_path);
		return NULL;
	}
	return tmp_path;
}

test_mockable
void free_firmware_image(struct firmware_image *image)
{
	/*
	 * The programmer is not allocated by load_firmware_image and must be
	 * preserved explicitly.
	 */
	const char *programmer = image->programmer;

	free(image->data);
	free(image->file_name);
	free(image->ro_version);
	free(image->rw_version_a);
	free(image->rw_version_b);
	free(image->ecrw_version_a);
	free(image->ecrw_version_b);
	memset(image, 0, sizeof(*image));
	image->programmer = programmer;
}

test_mockable
int reload_firmware_image(const char *file_path, struct firmware_image *image)
{
	free_firmware_image(image);
	return load_firmware_image(image, file_path, NULL);
}

test_mockable
int find_firmware_section(struct firmware_section *section,
			  const struct firmware_image *image,
			  const char *section_name)
{
	FmapAreaHeader *fah = NULL;
	uint8_t *ptr;

	memset(section, 0, sizeof(*section));
	ptr = fmap_find_by_name(
			image->data, image->size, image->fmap_header,
			section_name, &fah);
	if (!ptr)
		return -1;
	section->data = (uint8_t *)ptr;
	section->offset = fah->area_offset;
	section->size = fah->area_size;
	return 0;
}

test_mockable
int firmware_section_exists(const struct firmware_image *image,
			    const char *section_name)
{
	struct firmware_section section;
	find_firmware_section(&section, image, section_name);
	return section.data != NULL;
}

test_mockable
int preserve_firmware_section(const struct firmware_image *image_from,
			      struct firmware_image *image_to,
			      const char *section_name)
{
	struct firmware_section from, to;

	find_firmware_section(&from, image_from, section_name);
	find_firmware_section(&to, image_to, section_name);
	if (!from.data || !to.data) {
		VB2_DEBUG("Cannot find section %.*s: from=%p, to=%p\n",
			  FMAP_NAMELEN, section_name, from.data, to.data);
		return -1;
	}
	if (from.size > to.size) {
		WARN("Section %.*s is truncated after updated.\n",
		     FMAP_NAMELEN, section_name);
	}
	/* Use memmove in case if we need to deal with sections that overlap. */
	memmove(to.data, from.data, VB2_MIN(from.size, to.size));
	return 0;
}

test_mockable
int erase_firmware_section(struct firmware_image *image, const char *section_name)
{
	struct firmware_section section;

	find_firmware_section(&section, image, section_name);
	if (!section.size)
		return -1;

	memset(section.data, 0xff, section.size);
	return 0;
}

test_mockable
const struct vb2_gbb_header *find_gbb(const struct firmware_image *image)
{
	struct firmware_section section;
	struct vb2_gbb_header *gbb_header;

	find_firmware_section(&section, image, FMAP_RO_GBB);
	gbb_header = (struct vb2_gbb_header *)section.data;
	if (!futil_valid_gbb_header(gbb_header, section.size, NULL)) {
		ERROR("Cannot find GBB in image: %s.\n", image->file_name);
		return NULL;
	}
	return gbb_header;
}

static char *load_system_fwid(struct updater_config *cfg, const char *region)
{
	struct firmware_image image = {
		.programmer = cfg->image_current.programmer,
	};

	if (flashrom_read_region(&image, region, cfg->verbosity + 1) != VB2_SUCCESS) {
		ERROR("Failed to load %s\n", region);
		return NULL;
	}

	char *fwid = strndup((const char *)image.data, image.size);
	free_firmware_image(&image);

	return fwid;
}

test_mockable
char *load_system_frid(struct updater_config *cfg)
{
	return load_system_fwid(cfg, FMAP_RO_FRID);
}

static char *load_system_rw_fwid(struct updater_config *cfg)
{
	dut_property_t slot = dut_get_property(DUT_PROP_MAINFW_ACT, cfg);

	const char *slot_section = NULL;

	switch (slot) {
	case SLOT_A:
		slot_section = FMAP_RW_FWID_A;
		break;
	case SLOT_B:
		slot_section = FMAP_RW_FWID_B;
		break;
	default:
		ERROR("Failed to get slot\n");
		return NULL;
	}

	VB2_DEBUG("Using slot region: %s\n", slot_section);

	char *fwid = load_system_fwid(cfg, slot_section);

	VB2_DEBUG("Current RW FWID: %s\n", fwid);

	return fwid;
}

test_mockable
char *get_model_from_frid(const char *frid)
{
	char *model;
	char *from_dot;

	model = strdup(frid);
	from_dot = strchr(model, '.');
	if (!from_dot) {
		VB2_DEBUG("Missing dot in FRID: %s\n", model);
		free(model);
		return NULL;
	}

	*from_dot = '\0';
	return model;
}

/*
 * Different settings may have different SWWP programmers.
 */
static bool is_write_protection_enabled(struct updater_config *cfg,
					const char *programmer,
					enum dut_property_type swwp_type)
{
	/* Assume HW/SW WP are enabled if -1 error code is returned */
	bool hwwp = !!dut_get_property(DUT_PROP_WP_HW, cfg);
	bool swwp = !!dut_get_property(swwp_type, cfg);
	bool wp_enabled = hwwp && swwp;
	STATUS("Write protection (%s): %d (%s; HW=%d, SW=%d).\n", programmer,
	       wp_enabled, wp_enabled ? "enabled" : "disabled", hwwp, swwp);
	return wp_enabled;
}

test_mockable
bool is_ap_write_protection_enabled(struct updater_config *cfg)
{
	return is_write_protection_enabled(cfg, cfg->image.programmer, DUT_PROP_WP_SW_AP);
}

test_mockable
bool is_ec_write_protection_enabled(struct updater_config *cfg)
{
	return is_write_protection_enabled(cfg, cfg->ec_image.programmer, DUT_PROP_WP_SW_EC);
}

test_mockable
char *host_exec_output(const char *const argv[])
{
	assert(argv && *argv);

	/* Currently all commands we use do not have large output. */
	char buf[COMMAND_BUFFER_SIZE];
	struct subprocess_target output = {
		.type = TARGET_BUFFER_NULL_TERMINATED,
		.buffer = {
			.buf = buf,
			.size = sizeof(buf),
		},
	};

	buf[0] = '\0';
	int status = subprocess_run(argv, &subprocess_null, &output,
				    &subprocess_null);
	if (status == 0) {
		strip_string(buf, NULL);
		return strdup(buf);
	}

	if (status < 0)
		ERROR("Execution error %d for command: %s\n",
		      status, argv[0] ? argv[0] : "");
	else
		VB2_DEBUG("Command %s exited with status %d\n",
			  argv[0] ? argv[0] : "", status);

	return NULL;
}

static char *get_dut_control(const char *control_name)
{
	const char *const argv[] = {"dut-control", "-o", control_name, NULL};
	return host_exec_output(argv);
}

static int set_dut_control(const char *control_name, const char *value)
{
	char *arg;
	ASPRINTF(&arg, "%s:%s", control_name, value);
	const char *const argv[] = {"dut-control", arg, NULL};
	char *out = host_exec_output(argv);
	free(arg);
	if (!out)
		return -1;
	free(out);
	return 0;
}

test_mockable
void prepare_servo_control(struct servo_config *servo, bool on)
{
	const char *val = on ? "on" : "off";
	char *active = NULL;

	if (!servo || !servo->prepare_ctrl_name)
		return;

	if (on && servo->switch_to_ccd) {
		active = get_dut_control("active_dut_controller");
		if (!active || !*active)
			WARN("Failed to get active_dut_controller.\n");
	}

	/*
	 * Run prepare_ctrl_name before switching active_dut_controller: on
	 * dual C2D2+CCD setups with servod builds predating crrev.com/c/8884600
	 * (such as hdctools-release-1126.1), board ccd_cpu_fw_spi macros send
	 * unprefixed ec_uart_cmd commands (e.g. apshutdown) to c2d2, which are
	 * dropped once active_dut_controller turns off c2d2.ec_uart_en. On
	 * teardown, disable prepare_ctrl_name before restoring c2d2 so consoles
	 * are reconnected and flash/reset controls are released first.
	 */
	if (set_dut_control(servo->prepare_ctrl_name, val))
		WARN("Failed to set %s:%s.\n", servo->prepare_ctrl_name, val);

	/*
	 * Only switch when c2d2 is active; "neither" includes states where
	 * both c2d2 EC UART and CCD are enabled, where switching would turn
	 * off c2d2's EC UART without restoring it.
	 */
	if (active && strcmp(active, "c2d2") == 0) {
		INFO("Switching active_dut_controller from c2d2 to ccd.\n");
		/*
		 * Restore C2D2 on teardown even if switching fails, because
		 * active_v4_device turns off ec_uart_en before verifying CCD
		 * became active.
		 */
		servo->restore_dut_controller = "c2d2";
		if (set_dut_control("active_dut_controller", "ccd"))
			WARN("Failed to switch active_dut_controller to ccd.\n");
	} else if (!on && servo->restore_dut_controller) {
		INFO("Restoring active_dut_controller to %s.\n",
		     servo->restore_dut_controller);
		if (set_dut_control("active_dut_controller",
				    servo->restore_dut_controller))
			WARN("Failed to restore active_dut_controller to %s.\n",
			     servo->restore_dut_controller);
		servo->restore_dut_controller = NULL;
	}
	free(active);
}

test_mockable
char *host_detect_servo(struct servo_config *servo)
{
	const char *servo_port = getenv(ENV_SERVOD_PORT);
	const char *servo_name = getenv(ENV_SERVOD_NAME);
	const char *servo_id = servo_port, *servo_id_type = ENV_SERVOD_PORT;
	char *servo_type;
	const char *programmer = NULL;
	char *ret = NULL;
	char *servo_serial = NULL;

	static const char * const raiden_debug_spi = "raiden_debug_spi";
	static const char * const cpu_fw_spi = "cpu_fw_spi";
	static const char * const ccd_cpu_fw_spi = "ccd_cpu_fw_spi";
	const char *serial_name = "serialname";

	assert(servo);

	/* By default, no control is needed. */
	*servo = (struct servo_config){0};
	servo_type = get_dut_control("servo_type");
	VB2_DEBUG("servo_type: %s\n", servo_type ? servo_type : "<null>");

	/* dut-control defaults to port 9999, or non-empty servo_name. */
	if (!servo_id || !*servo_id) {
		if (servo_name && *servo_name) {
			servo_id = servo_name;
			servo_id_type = ENV_SERVOD_NAME;
		} else {
			servo_id = "9999";
		}
	}
	assert(servo_id && *servo_id);

	/* servo_type names: chromite/lib/firmware/servo_lib.py */
	if (!servo_type || !*servo_type) {
		ERROR("Failed to get servo type. Check servod.\n");
	} else if (strcmp(servo_type, "servo_v2") == 0) {
		VB2_DEBUG("Selected Servo V2.\n");
		programmer = "ft2232_spi:type=google-servo-v2";
		servo->prepare_ctrl_name = cpu_fw_spi;
	} else if (strstr(servo_type, "servo_micro")) {
		VB2_DEBUG("Selected Servo Micro.\n");
		programmer = raiden_debug_spi;
		servo->prepare_ctrl_name = cpu_fw_spi;
		serial_name = "servo_micro_serialname";
	} else if (strstr(servo_type, "ccd")) {
		VB2_DEBUG("Selected CCD.\n");
		programmer = "raiden_debug_spi:target=AP,custom_rst=true";
		servo->prepare_ctrl_name = ccd_cpu_fw_spi;
		serial_name = "ccd_serialname";
		/*
		 * On dual C2D2 + CCD setups, C2D2 drives EC UART while active,
		 * which causes GSC to disable the CCD AP SPI bridge.
		 */
		servo->switch_to_ccd = strstr(servo_type, "c2d2") != NULL;
	} else if (strstr(servo_type, "c2d2")) {
		/* Most C2D2 devices don't support flashing AP, so this must
		 * come after CCD.
		 */
		VB2_DEBUG("Selected C2D2.\n");
		programmer = raiden_debug_spi;
		servo->prepare_ctrl_name = cpu_fw_spi;
		serial_name = "c2d2_serialname";
	} else {
		WARN("Unknown servo: %s\nAssuming debug header.\n", servo_type);
		programmer = raiden_debug_spi;
		servo->prepare_ctrl_name = cpu_fw_spi;
	}

	/*
	 * To support "multiple servos connected but only one servod running" we
	 * should always try to get the serial number.
	 */
	VB2_DEBUG("Select servod by %s=%s\n", servo_id_type, servo_id);
	servo_serial = get_dut_control(serial_name);
	VB2_DEBUG("Servo SN=%s (serial name: %s)\n",
		  servo_serial ? servo_serial : "<null>", serial_name);
	if (!servo_serial || !*servo_serial) {
		ERROR("Failed to get serial: %s=%s\n", servo_id_type, servo_id);
		/* If there is no servo serial, undo the prepare_ctrl_name. */
		*servo = (struct servo_config){0};
	} else if (programmer) {
		const char prefix = strchr(programmer, ':') ? ',' : ':';
		ASPRINTF(&ret, "%s%cserial=%s", programmer, prefix,
			 servo_serial);
		VB2_DEBUG("Servo programmer: %s\n", ret);
	}

	free(servo_type);
	free(servo_serial);

	return ret;
}

/*
 * Returns 1 if the programmers in image1 and image2 are the same.
 */
static int is_the_same_programmer(const struct firmware_image *image1,
				  const struct firmware_image *image2)
{
	assert(image1 && image2);

	/* Including if both are NULL. */
	if (image1->programmer == image2->programmer)
		return 1;

	/* Not the same if either one is NULL. */
	if (!image1->programmer || !image2->programmer)
		return 0;

	return strcmp(image1->programmer, image2->programmer) == 0;
}

static void handle_retry_delay_and_servo(const struct updater_config *cfg,
					 int i, int tries, const char *op)
{
	if (cfg->servo.prepare_ctrl_name) {
		WARN("Retry %s firmware (%d/%d) after 5s recovery delay...\n",
		     op, i, tries);
		/* Delay to allow GSC and servod to recover after reset */
		sleep(5);
	} else {
		WARN("Retry %s firmware (%d/%d)...\n", op, i, tries);
	}
}

test_mockable
int load_system_firmware(struct updater_config *cfg,
			 struct firmware_image *image)
{
	if (!strcmp(image->programmer, FLASHROM_PROGRAMMER_INTERNAL_EC))
		WARN("%s: flashrom support for CrOS EC is EOL.\n", __func__);

	int r, i;
	const int tries = 1 + get_config_quirk(QUIRK_EXTRA_RETRIES, cfg);

	int verbose = cfg->verbosity + 1; /* libflashrom verbose 1 = WARN. */

	for (i = 1, r = -1; i <= tries && r != 0; i++, verbose++) {
		if (i > 1)
			handle_retry_delay_and_servo(cfg, i, tries, "reading");
		INFO("Reading SPI Flash (programmer %s)...\n",
		     image->programmer);
		if (flashrom_read_image(image, NULL, 0, verbose) == VB2_SUCCESS)
			r = 0;
	}
	if (r) {
		/* Read failure, the content cannot be trusted. */
		free_firmware_image(image);
	} else {
		/*
		 * Parse the contents. Note the image->data will remain even
		 * if parsing failed - this is important for system firmware
		 * because we may be trying to recover a device with corrupted
		 * firmware.
		 */
		r = parse_firmware_image(image);
	}
	return r;
}

test_mockable
int write_system_firmware(struct updater_config *cfg,
			  const struct firmware_image *image,
			  const char * const regions[],
			  const size_t regions_len)
{
	if (!strcmp(image->programmer, FLASHROM_PROGRAMMER_INTERNAL_EC)) {
		WARN("%s: flashrom support for CrOS EC is EOL.\n", __func__);
	}

	int r = 0, i;
	const int tries = 1 + get_config_quirk(QUIRK_EXTRA_RETRIES, cfg);
	struct firmware_image *flash_contents = NULL;

	if (cfg->use_diff_image && cfg->image_current.data &&
	    is_the_same_programmer(&cfg->image_current, image))
		flash_contents = &cfg->image_current;

	int verbose = cfg->verbosity + 1; /* libflashrom verbose 1 = WARN. */

	for (i = 1, r = -1; i <= tries && r != 0; i++, verbose++) {
		if (i > 1)
			handle_retry_delay_and_servo(cfg, i, tries, "writing");
		INFO("Writing SPI Flash (programmer %s)...\n",
		     image->programmer);
		if (flashrom_write_image(image, regions, regions_len, flash_contents,
					 !!cfg->do_verify, verbose) == VB2_SUCCESS)
			r = 0;
		/*
		 * Force a newline to flush stdout in case if
		 * flashrom_write_image left some messages in the buffer.
		 */
		fprintf(stdout, "\n");
	}
	return r;
}

test_mockable
const char *get_firmware_rootkey_hash(const struct firmware_image *image)
{
	const struct vb2_gbb_header *gbb = NULL;
	const struct vb2_packed_key *rootkey = NULL;

	assert(image->data);

	gbb = find_gbb(image);
	if (!gbb) {
		WARN("No GBB found in image.\n");
		return NULL;
	}

	rootkey = get_rootkey(gbb);
	if (!rootkey) {
		WARN("No rootkey found in image.\n");
		return NULL;
	}

	return packed_key_sha1_string(rootkey);
}

test_mockable
int overwrite_section(struct firmware_image *image,
			     const char *fmap_section, size_t offset,
			     size_t size, const uint8_t *new_values)
{
	struct firmware_section section;

	find_firmware_section(&section, image, fmap_section);
	if (section.size < offset + size) {
		ERROR("Section smaller than given offset + size\n");
		return -1;
	}

	if (memcmp(section.data + offset, new_values, size) == 0) {
		VB2_DEBUG("Section already contains given values.\n");
		return 0;
	}

	memcpy(section.data + offset, new_values, size);
	return 0;
}

test_mockable
enum check_fwid_return_value check_if_update_needed_with_fwid(struct updater_config *cfg,
		bool wp_enabled)
{
	if (cfg->dut_is_remote) {
		/*
		 * Necessary informaions including mainfw_act are not available for remote dut.
		 * Interrupt the check.
		 */
		ERROR("--check-fwid is not supported for remote dut.\n");
		return FWID_CHECK_ERR;
	}

	if (!wp_enabled) {
		VB2_DEBUG("WP disabled, checking RO FWID compatibility\n");

		if (!cfg->image.ro_version) {
			ERROR("Failed to get RO FWID from new image.\n");
			return FWID_CHECK_ERR;
		}

		char *current_frid = load_system_frid(cfg);

		if (!current_frid) {
			ERROR("Failed to get current RO FWID.\n");
			return FWID_CHECK_ERR;
		}

		int res = strcmp(current_frid, cfg->image.ro_version);

		free(current_frid);

		if (res != 0)
			return FWID_CHECK_UPDATE_NEEDED;
	}

	if (!cfg->image.rw_version_a) {
		ERROR("Failed to get RW FWID from new image.\n");
		return FWID_CHECK_ERR;
	}

	char *current_fwid = load_system_rw_fwid(cfg);

	if (!current_fwid) {
		ERROR("Failed to get current RW FWID.\n");
		return FWID_CHECK_ERR;
	}

	int res = strcmp(current_fwid, cfg->image.rw_version_a);

	free(current_fwid);

	if (res == 0)
		return FWID_CHECK_UPDATE_SKIPPED;

	return FWID_CHECK_UPDATE_NEEDED;
}
