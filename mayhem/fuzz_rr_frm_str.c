// Presentation-format RR parser (str2host.c, rr.c, host2str.c) for every RR type.
#include <ldns/ldns.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *str = malloc(size + 1);
	if (!str)
		return -1;
	memcpy(str, data, size);
	str[size] = '\0';

	ldns_rr *rr = NULL;
	ldns_status st = ldns_rr_new_frm_str(&rr, str, 3600, NULL, NULL);
	free(str);
	if (st != LDNS_STATUS_OK)
		return -1;

	char *out = ldns_rr2str(rr);
	free(out);
	ldns_rr *c = ldns_rr_clone(rr);
	ldns_rr_free(c);
	uint8_t *w = NULL;
	size_t wl = 0;
	if (ldns_rr2wire(&w, rr, LDNS_SECTION_ANSWER, &wl) == LDNS_STATUS_OK)
		free(w);
	ldns_rr_free(rr);
	return 0;
}
