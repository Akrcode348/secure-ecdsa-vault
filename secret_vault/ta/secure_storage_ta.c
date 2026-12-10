/* SPDX-License-Identifier: BSD-2-Clause */

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <stdbool.h>
#include <string.h>
#include <secure_storage_ta.h>

#define KEY_BITS	256
#define COORD_SIZE	32
#define SIG_SIZE	64	/* r || s for P-256 */

static const char key_id[] = "vault_ecdsa_key";

TEE_Result TA_CreateEntryPoint(void)
{
	return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types,
				    TEE_Param params[4], void **sess_ctx)
{
	(void)param_types;
	(void)params;
	(void)sess_ctx;
	return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *sess_ctx)
{
	(void)sess_ctx;
}

static TEE_Result open_key(TEE_ObjectHandle *h)
{
	return TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, key_id,
					sizeof(key_id) - 1,
					TEE_DATA_FLAG_ACCESS_READ, h);
}

static TEE_Result generate_key(void)
{
	TEE_Result res;
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_ObjectHandle stored = TEE_HANDLE_NULL;
	TEE_Attribute attr;

	/* Refuse to overwrite an existing key */
	res = open_key(&stored);
	if (res == TEE_SUCCESS) {
		TEE_CloseObject(stored);
		return TEE_ERROR_ACCESS_CONFLICT;
	}
	if (res != TEE_ERROR_ITEM_NOT_FOUND)
		return res;

	res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR,
					  KEY_BITS, &key);
	if (res)
		return res;

	TEE_InitValueAttribute(&attr, TEE_ATTR_ECC_CURVE,
			       TEE_ECC_CURVE_NIST_P256, 0);
	res = TEE_GenerateKey(key, KEY_BITS, &attr, 1);
	if (res)
		goto out;

	res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE, key_id,
					 sizeof(key_id) - 1,
					 TEE_DATA_FLAG_ACCESS_READ |
					 TEE_DATA_FLAG_ACCESS_WRITE_META,
					 key, NULL, 0, &stored);
	if (res == TEE_SUCCESS)
		TEE_CloseObject(stored);
out:
	TEE_FreeTransientObject(key);
	return res;
}

static TEE_Result get_coord(TEE_ObjectHandle obj, uint32_t attr, uint8_t *out)
{
	uint8_t tmp[COORD_SIZE];
	uint32_t sz = sizeof(tmp);
	TEE_Result res = TEE_GetObjectBufferAttribute(obj, attr, tmp, &sz);

	if (res)
		return res;
	if (sz > COORD_SIZE)
		return TEE_ERROR_GENERIC;
	/* right-align so X and Y are always 32 bytes */
	memset(out, 0, COORD_SIZE - sz);
	memcpy(out + COORD_SIZE - sz, tmp, sz);
	return TEE_SUCCESS;
}

/* Only the PUBLIC attributes are ever read */
static TEE_Result get_public_key(uint32_t pt, TEE_Param p[4])
{
	const uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
					     TEE_PARAM_TYPE_NONE,
					     TEE_PARAM_TYPE_NONE,
					     TEE_PARAM_TYPE_NONE);
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_Result res;

	if (pt != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	if (p[0].memref.size < 2 * COORD_SIZE) {
		p[0].memref.size = 2 * COORD_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}
	res = open_key(&key);
	if (res)
		return res;

	res = get_coord(key, TEE_ATTR_ECC_PUBLIC_VALUE_X, p[0].memref.buffer);
	if (!res)
		res = get_coord(key, TEE_ATTR_ECC_PUBLIC_VALUE_Y,
				(uint8_t *)p[0].memref.buffer + COORD_SIZE);
	if (!res)
		p[0].memref.size = 2 * COORD_SIZE;
	TEE_CloseObject(key);
	return res;
}

static TEE_Result sha256(const void *msg, size_t len,
			 uint8_t *dg, uint32_t *dlen)
{
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_Result res = TEE_AllocateOperation(&op, TEE_ALG_SHA256,
					       TEE_MODE_DIGEST, 0);

	if (res)
		return res;
	res = TEE_DigestDoFinal(op, msg, len, dg, dlen);
	TEE_FreeOperation(op);
	return res;
}

static TEE_Result sign_or_verify(uint32_t pt, TEE_Param p[4], bool do_sign)
{
	const uint32_t exp_sign = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
						  TEE_PARAM_TYPE_MEMREF_OUTPUT,
						  TEE_PARAM_TYPE_NONE,
						  TEE_PARAM_TYPE_NONE);
	const uint32_t exp_verify = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
						    TEE_PARAM_TYPE_MEMREF_INPUT,
						    TEE_PARAM_TYPE_NONE,
						    TEE_PARAM_TYPE_NONE);
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	uint8_t digest[32];
	uint32_t dlen = sizeof(digest);
	uint32_t slen;
	TEE_Result res;

	if (pt != (do_sign ? exp_sign : exp_verify))
		return TEE_ERROR_BAD_PARAMETERS;
	if (do_sign && p[1].memref.size < SIG_SIZE) {
		p[1].memref.size = SIG_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = open_key(&key);
	if (res)
		return res;
	res = sha256(p[0].memref.buffer, p[0].memref.size, digest, &dlen);
	if (res)
		goto out;
	res = TEE_AllocateOperation(&op, TEE_ALG_ECDSA_P256,
				    do_sign ? TEE_MODE_SIGN : TEE_MODE_VERIFY,
				    KEY_BITS);
	if (res)
		goto out;
	res = TEE_SetOperationKey(op, key);
	if (res)
		goto out;

	if (do_sign) {
		slen = p[1].memref.size;
		res = TEE_AsymmetricSignDigest(op, NULL, 0, digest, dlen,
					       p[1].memref.buffer, &slen);
		if (!res)
			p[1].memref.size = slen;
	} else {
		res = TEE_AsymmetricVerifyDigest(op, NULL, 0, digest, dlen,
						 p[1].memref.buffer,
						 p[1].memref.size);
	}
out:
	if (op)
		TEE_FreeOperation(op);
	TEE_CloseObject(key);
	return res;
}

TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx, uint32_t cmd_id,
				      uint32_t param_types, TEE_Param params[4])
{
	(void)sess_ctx;

	switch (cmd_id) {
	case TA_SECRET_VAULT_CMD_GENERATE_KEY:
		return generate_key();
	case TA_SECRET_VAULT_CMD_GET_PUBLIC_KEY:
		return get_public_key(param_types, params);
	case TA_SECRET_VAULT_CMD_SIGN:
		return sign_or_verify(param_types, params, true);
	case TA_SECRET_VAULT_CMD_VERIFY:
		return sign_or_verify(param_types, params, false);
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}
}
