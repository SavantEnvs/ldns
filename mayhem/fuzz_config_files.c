// Config-file parsers: resolv.conf (ldns_resolver_new_frm_fp) and hosts file (ldns_get_rr_list_hosts_frm_fp).
#include <ldns/ldns.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2)
		return -1;
	FILE *fp = fmemopen((void *)(data + 1), size - 1, "r");
	if (!fp)
		return -1;
	if (data[0] & 1) {
		ldns_resolver *res = NULL;
		if (ldns_resolver_new_frm_fp(&res, fp) == LDNS_STATUS_OK)
			ldns_resolver_deep_free(res);
	} else {
		ldns_rr_list *l = ldns_get_rr_list_hosts_frm_fp(fp);
		if (l) {
			char *s = ldns_rr_list2str(l);
			free(s);
			ldns_rr_list_deep_free(l);
		}
	}
	fclose(fp);
	return 0;
}
