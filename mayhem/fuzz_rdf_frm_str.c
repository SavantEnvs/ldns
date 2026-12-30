// Per-rdata-type text parsers (ldns_str2rdf_*): first byte selects the rdf type, the rest is the text.
#include <ldns/ldns.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return -1;
	/* every ldns_rdf_type from LDNS_RDF_TYPE_NONE+1 up to LDNS_RDF_TYPE_IPN */
	ldns_rdf_type type = (ldns_rdf_type)(1 + data[0] % LDNS_RDF_TYPE_IPN);
	size_t n = size - 1;
	char *str = malloc(n + 1);
	if (!str)
		return -1;
	memcpy(str, data + 1, n);
	str[n] = '\0';

	ldns_rdf *rdf = ldns_rdf_new_frm_str(type, str);
	free(str);
	if (!rdf)
		return -1;
	char *out = ldns_rdf2str(rdf);
	free(out);
	ldns_rdf *c = ldns_rdf_clone(rdf);
	ldns_rdf_deep_free(c);
	ldns_rdf_deep_free(rdf);
	return 0;
}
