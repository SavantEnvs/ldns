// Private-key file parser (keys.c, BIND private-key format + OpenSSL import).
#include <ldns/ldns.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return -1;
	FILE *fp = fmemopen((void *)data, size, "r");
	if (!fp)
		return -1;
	ldns_key *key = NULL;
	ldns_status st = ldns_key_new_frm_fp(&key, fp);
	fclose(fp);
	if (st != LDNS_STATUS_OK)
		return -1;
	ldns_rr *rr = ldns_key2rr(key);
	if (rr) {
		char *s = ldns_rr2str(rr);
		free(s);
		ldns_rr_free(rr);
	}
	ldns_key_deep_free(key);
	return 0;
}
