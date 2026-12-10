/* SPDX-License-Identifier: BSD-2-Clause */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <tee_client_api.h>
#include <secure_storage_ta.h>

#define SIG_SIZE 64

/* GlobalPlatform code, not defined in the client headers */
#define VAULT_ERR_SIGNATURE_INVALID 0xFFFF3072

static void die(const char *what, TEEC_Result res, uint32_t origin)
{
	fprintf(stderr, "%s failed: 0x%x (origin 0x%x)\n", what, res, origin);
	exit(1);
}

static void print_hex(const uint8_t *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		printf("%02x", b[i]);
	printf("\n");
}

static int parse_hex(const char *s, uint8_t *out, size_t n)
{
	size_t i;
	unsigned int v;

	if (strlen(s) != 2 * n)
		return -1;
	for (i = 0; i < n; i++) {
		if (sscanf(s + 2 * i, "%2x", &v) != 1)
			return -1;
		out[i] = (uint8_t)v;
	}
	return 0;
}

int main(int argc, char *argv[])
{
	TEEC_Context ctx;
	TEEC_Session sess;
	TEEC_Operation op;
	TEEC_UUID uuid = TA_SECRET_VAULT_UUID;
	TEEC_Result res;
	uint32_t origin;
	uint8_t buf[64];

	if (argc < 2) {
		fprintf(stderr,
			"usage: %s genkey | pubkey | sign <msg> | verify <msg> <sighex>\n",
			argv[0]);
		return 1;
	}

	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS)
		die("InitializeContext", res, 0);
	res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC,
			       NULL, NULL, &origin);
	if (res != TEEC_SUCCESS)
		die("OpenSession", res, origin);

	memset(&op, 0, sizeof(op));

	if (!strcmp(argv[1], "genkey")) {
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE,
						 TEEC_NONE, TEEC_NONE);
		res = TEEC_InvokeCommand(&sess, TA_SECRET_VAULT_CMD_GENERATE_KEY,
					 &op, &origin);
		if (res == TEEC_ERROR_ACCESS_CONFLICT)
			printf("Key already exists; refusing to overwrite.\n");
		else if (res != TEEC_SUCCESS)
			die("genkey", res, origin);
		else
			printf("Key pair generated inside the secure world.\n");

	} else if (!strcmp(argv[1], "pubkey")) {
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
						 TEEC_NONE, TEEC_NONE, TEEC_NONE);
		op.params[0].tmpref.buffer = buf;
		op.params[0].tmpref.size = sizeof(buf);
		res = TEEC_InvokeCommand(&sess, TA_SECRET_VAULT_CMD_GET_PUBLIC_KEY,
					 &op, &origin);
		if (res != TEEC_SUCCESS)
			die("pubkey", res, origin);
		printf("public key (X||Y): ");
		print_hex(buf, op.params[0].tmpref.size);

	} else if (!strcmp(argv[1], "sign") && argc == 3) {
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
						 TEEC_MEMREF_TEMP_OUTPUT,
						 TEEC_NONE, TEEC_NONE);
		op.params[0].tmpref.buffer = argv[2];
		op.params[0].tmpref.size = strlen(argv[2]);
		op.params[1].tmpref.buffer = buf;
		op.params[1].tmpref.size = sizeof(buf);
		res = TEEC_InvokeCommand(&sess, TA_SECRET_VAULT_CMD_SIGN,
					 &op, &origin);
		if (res != TEEC_SUCCESS)
			die("sign", res, origin);
		printf("signature: ");
		print_hex(buf, op.params[1].tmpref.size);

	} else if (!strcmp(argv[1], "verify") && argc == 4) {
		if (parse_hex(argv[3], buf, SIG_SIZE)) {
			fprintf(stderr, "signature must be 128 hex chars\n");
			return 1;
		}
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
						 TEEC_MEMREF_TEMP_INPUT,
						 TEEC_NONE, TEEC_NONE);
		op.params[0].tmpref.buffer = argv[2];
		op.params[0].tmpref.size = strlen(argv[2]);
		op.params[1].tmpref.buffer = buf;
		op.params[1].tmpref.size = SIG_SIZE;
		res = TEEC_InvokeCommand(&sess, TA_SECRET_VAULT_CMD_VERIFY,
					 &op, &origin);
		if (res == TEEC_SUCCESS)
			printf("signature VALID\n");
		else if (res == VAULT_ERR_SIGNATURE_INVALID)
			printf("signature INVALID\n");
		else
			die("verify", res, origin);

	} else {
		fprintf(stderr, "bad command or arguments\n");
		return 1;
	}

	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);
	return 0;
}
