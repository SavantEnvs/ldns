// Master-file (zone) parser: ldns_zone_new_frm_fp and ldns_dnssec_zone_new_frm_fp, over an in-memory FILE.
#include <ldns/ldns.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return -1;
	int ok = 0;

	FILE *fp = fmemopen((void *)data, size, "r");
	if (!fp)
		return -1;
	ldns_zone *z = NULL;
	int line = 1;
	if (ldns_zone_new_frm_fp_l(&z, fp, NULL, 3600, LDNS_RR_CLASS_IN, &line) == LDNS_STATUS_OK) {
		char *s = ldns_rr_list2str(ldns_zone_rrs(z));
		free(s);
		ok = 1;
	}
	if (z)
		ldns_zone_deep_free(z);
	fclose(fp);

	fp = fmemopen((void *)data, size, "r");
	if (!fp)
		return ok ? 0 : -1;
	ldns_dnssec_zone *dz = NULL;
	if (ldns_dnssec_zone_new_frm_fp(&dz, fp, NULL, 3600, LDNS_RR_CLASS_IN) == LDNS_STATUS_OK) {
		ldns_dnssec_zone_mark_glue(dz);
		ldns_dnssec_zone_deep_free(dz);
		ok = 1;
	} else if (dz) {
		ldns_dnssec_zone_deep_free(dz);
	}
	fclose(fp);
	return ok ? 0 : -1;
}
