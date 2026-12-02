/* Copyright 2025 The ChromiumOS Authors
 * Use of this source code is governed by a BSD-style license that can be
 * found in the LICENSE file.
 */

#include "unit_tests.h"
#include "updater_utils.h"

#define MAX_RECORDED_CMDS 8

static const char *mock_servo_type;
static const char *mock_serial;
static const char *mock_active_controller;
static const char *mock_fail_cmd;

static char recorded_cmds[MAX_RECORDED_CMDS][64];
static int recorded_cmd_count;
static int active_controller_queries;

static void reset_recorded_cmds(void)
{
	memset(recorded_cmds, 0, sizeof(recorded_cmds));
	recorded_cmd_count = 0;
	active_controller_queries = 0;
}

/* To emulate servo responses. */
char *host_exec_output(const char *const argv[])
{
	if (!argv || !argv[0] || strcmp(argv[0], "dut-control") != 0)
		return NULL;

	/* Getter: dut-control -o <control> */
	if (argv[1] && strcmp(argv[1], "-o") == 0 && argv[2]) {
		if (strcmp(argv[2], "servo_type") == 0)
			return mock_servo_type ? strdup(mock_servo_type) : NULL;
		if (strcmp(argv[2], "active_dut_controller") == 0) {
			active_controller_queries++;
			return mock_active_controller ? strdup(mock_active_controller) : NULL;
		}
		return mock_serial ? strdup(mock_serial) : NULL;
	}

	/* Setter: dut-control <control>:<value> */
	if (argv[1]) {
		if (recorded_cmd_count < MAX_RECORDED_CMDS) {
			snprintf(recorded_cmds[recorded_cmd_count], sizeof(recorded_cmds[0]),
				 "%s", argv[1]);
			recorded_cmd_count++;
		}
		if (mock_fail_cmd && strcmp(argv[1], mock_fail_cmd) == 0)
			return NULL;
		return strdup("");
	}

	return NULL;
}

static void test_servo_detect(void)
{
	struct servo_config servo = {0};
	char *prog;

	setenv(ENV_SERVOD_PORT, "1234", 1);
	setenv(ENV_SERVOD_NAME, "some-servo-name", 1);
	mock_serial = "serial-number";

	mock_servo_type = "servo_v2";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "ft2232_spi:type=google-servo-v2,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo servo_v2");
	free(prog);

	mock_servo_type = "servo_micro";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "raiden_debug_spi:serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo servo_micro");
	free(prog);

	mock_servo_type = "servo_v4p1_with_servo_micro_and_ccd_cr50";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "raiden_debug_spi:serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo dual servo_micro + ccd_cr50");
	free(prog);

	mock_servo_type = "ccd_cr50";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog,
		       "raiden_debug_spi:target=AP,custom_rst=true,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "ccd_cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo ccd_cr50");
	free(prog);

	mock_servo_type = "ccd_gsc";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog,
		       "raiden_debug_spi:target=AP,custom_rst=true,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "ccd_cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo ccd_gsc");
	free(prog);

	mock_servo_type = "ccd_ti50";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog,
		       "raiden_debug_spi:target=AP,custom_rst=true,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "ccd_cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo ccd_ti50");
	free(prog);

	mock_servo_type = "c2d2";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "raiden_debug_spi:serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo c2d2");
	free(prog);

	mock_servo_type = "servo_v4p1_with_c2d2_and_ccd_cr50";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog,
		       "raiden_debug_spi:target=AP,custom_rst=true,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "ccd_cpu_fw_spi") ||
			!servo.switch_to_ccd,
		0, "Servo dual c2d2 + ccd_cr50");
	free(prog);

	mock_servo_type = "servo_v4p1_with_c2d2_and_ccd_gsc";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog,
		       "raiden_debug_spi:target=AP,custom_rst=true,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "ccd_cpu_fw_spi") ||
			!servo.switch_to_ccd,
		0, "Servo dual c2d2 + ccd_gsc");
	free(prog);

	mock_servo_type = "<unknown>";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "raiden_debug_spi:serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo unknown");
	free(prog);

	mock_servo_type = "servo_v4p1_with_c2d2_and_ccd_cr50";
	mock_serial = "";
	prog = host_detect_servo(&servo);
	TEST_EQ(prog == NULL && servo.prepare_ctrl_name == NULL && !servo.switch_to_ccd,
		1, "Servo missing serial clears prepare controls");

	mock_servo_type = NULL;
	mock_serial = NULL;
	prog = host_detect_servo(&servo);
	TEST_EQ(prog == NULL && servo.prepare_ctrl_name == NULL && !servo.switch_to_ccd,
		1, "Servo null");

	mock_serial = "serial-number";
	setenv(ENV_SERVOD_PORT, "", 1);
	setenv(ENV_SERVOD_NAME, "some-servo-name", 1);
	mock_servo_type = "servo_v2";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "ft2232_spi:type=google-servo-v2,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo no port");
	free(prog);

	setenv(ENV_SERVOD_PORT, "1234", 1);
	setenv(ENV_SERVOD_NAME, "", 1);
	mock_servo_type = "servo_v2";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "ft2232_spi:type=google-servo-v2,serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo no name");
	free(prog);

	setenv(ENV_SERVOD_PORT, "", 1);
	setenv(ENV_SERVOD_NAME, "", 1);
	mock_servo_type = "<unknown>";
	prog = host_detect_servo(&servo);
	TEST_EQ(strcmp(prog, "raiden_debug_spi:serial=serial-number") ||
			strcmp(servo.prepare_ctrl_name, "cpu_fw_spi") ||
			servo.switch_to_ccd,
		0, "Servo nothing");
	free(prog);
}

static void test_prepare_servo_control(void)
{
	struct servo_config servo = {0};
	char *prog;

	mock_serial = "serial-number";
	mock_fail_cmd = NULL;

	/* Single controller: no active_dut_controller calls. */
	mock_servo_type = "servo_v4p1_with_ccd_cr50";
	mock_active_controller = "neither";
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(active_controller_queries, 0, "Single CCD skips active_dut_controller query");
	TEST_EQ(recorded_cmd_count, 2, "Single CCD command count");
	TEST_STR_EQ(recorded_cmds[0], "ccd_cpu_fw_spi:on", "Single CCD on");
	TEST_STR_EQ(recorded_cmds[1], "ccd_cpu_fw_spi:off", "Single CCD off");

	/* Dual C2D2 + CCD with C2D2 active: switch to CCD and restore C2D2. */
	mock_servo_type = "servo_v4p1_with_c2d2_and_ccd_cr50";
	mock_active_controller = "c2d2";
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 4, "Dual C2D2+CCD switch/restore count");
	TEST_STR_EQ(recorded_cmds[0], "ccd_cpu_fw_spi:on",
		    "Enable CCD SPI while C2D2 EC UART is still on");
	TEST_STR_EQ(recorded_cmds[1], "active_dut_controller:ccd",
		    "Switch active controller to CCD after SPI setup");
	TEST_STR_EQ(recorded_cmds[2], "ccd_cpu_fw_spi:off", "Disable CCD SPI");
	TEST_STR_EQ(recorded_cmds[3], "active_dut_controller:c2d2",
		    "Restore active controller to C2D2 after SPI");
	TEST_PTR_EQ(servo.restore_dut_controller, NULL,
		    "Teardown clears restore_dut_controller");

	/* Dual C2D2 + CCD when CCD is already active: no switch or restore. */
	mock_active_controller = "ccd_cr50";
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 2, "Dual C2D2+CCD already CCD count");
	TEST_STR_EQ(recorded_cmds[0], "ccd_cpu_fw_spi:on", "Already CCD on");
	TEST_STR_EQ(recorded_cmds[1], "ccd_cpu_fw_spi:off", "Already CCD off");

	/* Dual C2D2 + CCD when active controller is "neither": no switch or restore. */
	mock_active_controller = "neither";
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 2, "Dual C2D2+CCD neither count");
	TEST_STR_EQ(recorded_cmds[0], "ccd_cpu_fw_spi:on", "Neither CCD on");
	TEST_STR_EQ(recorded_cmds[1], "ccd_cpu_fw_spi:off", "Neither CCD off");
	TEST_PTR_EQ(servo.restore_dut_controller, NULL,
		    "Neither leaves restore_dut_controller unset");

	/* Switch failure when C2D2 was active still restores C2D2 on teardown. */
	mock_active_controller = "c2d2";
	mock_fail_cmd = "active_dut_controller:ccd";
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 4, "Switch failure still restores C2D2");
	TEST_STR_EQ(recorded_cmds[3], "active_dut_controller:c2d2",
		    "Restore C2D2 after failed switch");
	TEST_PTR_EQ(servo.restore_dut_controller, NULL,
		    "Failed switch teardown clears restore_dut_controller");

	/* prepare_ctrl_name failure still switches to CCD and restores C2D2. */
	mock_fail_cmd = "ccd_cpu_fw_spi:on";
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 4, "prepare_ctrl_name failure still switches/restores");
	TEST_STR_EQ(recorded_cmds[1], "active_dut_controller:ccd",
		    "Switch to CCD after prepare_ctrl_name failure");
	TEST_STR_EQ(recorded_cmds[3], "active_dut_controller:c2d2",
		    "Restore C2D2 after prepare_ctrl_name failure");
	TEST_PTR_EQ(servo.restore_dut_controller, NULL,
		    "prepare_ctrl_name failure teardown clears restore_dut_controller");

	/* Restore failure still clears restore_dut_controller on teardown. */
	mock_fail_cmd = "active_dut_controller:c2d2";
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 4, "Restore failure still runs all commands");
	TEST_PTR_EQ(servo.restore_dut_controller, NULL,
		    "Failed restore still clears restore_dut_controller");
	mock_fail_cmd = NULL;

	/* Getter failure for active_dut_controller skips switching/restoring. */
	mock_active_controller = NULL;
	prog = host_detect_servo(&servo);
	free(prog);
	reset_recorded_cmds();
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 2, "Getter failure skips switch/restore");
	TEST_STR_EQ(recorded_cmds[0], "ccd_cpu_fw_spi:on", "Getter failure on");
	TEST_STR_EQ(recorded_cmds[1], "ccd_cpu_fw_spi:off", "Getter failure off");

	/* Non-servo path (NULL servo or NULL prepare_ctrl_name) is a no-op. */
	servo.prepare_ctrl_name = NULL;
	reset_recorded_cmds();
	prepare_servo_control(NULL, true);
	prepare_servo_control(&servo, true);
	prepare_servo_control(&servo, false);
	TEST_EQ(recorded_cmd_count, 0, "Non-servo path sends no commands");
}

int main(int argc, char *argv[])
{
	test_servo_detect();
	test_prepare_servo_control();

	return !gTestSuccess;
}
