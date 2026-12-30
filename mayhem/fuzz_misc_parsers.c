// Small text/wire parsers: durations, TTL periods, and EDNS option lists built from wire OPT rdata.
#include <ldns/ldns.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return -1;
	char *str = malloc(size + 1);
	if (!str)
		return -1;
	memcpy(str, data + 1, size - 1);
	str[size - 1] = '\0';

	if (data[0] & 1) {
		ldns_duration_type *d = ldns_duration_create_from_string(str);
		if (d) {
			char *s = ldns_duration2string(d);
			free(s);
			(void)ldns_duration2time(d);
			ldns_duration_cleanup(d);
		}
	} else {
		const char *end = NULL;
		(void)ldns_str2period(str, &end);
	}
	free(str);

	/* EDNS options: wrap the bytes as the rdata of an OPT RR in a minimal response */
	size_t rdlen = size - 1 > 0xffff ? 0xffff : size - 1;
	size_t wl = 12 + 1 + 10 + rdlen;
	uint8_t *w = calloc(1, wl);
	if (!w)
		return 0;
	w[7] = 0;
	w[11] = 1;                 /* ARCOUNT = 1 */
	w[12] = 0;                 /* root owner */
	w[13] = 0; w[14] = 41;     /* type OPT */
	w[15] = 16; w[16] = 0;     /* udp size */
	w[21] = (uint8_t)(rdlen >> 8); w[22] = (uint8_t)rdlen;
	memcpy(w + 23, data + 1, rdlen);
	ldns_pkt *pkt = NULL;
	if (ldns_wire2pkt(&pkt, w, wl) == LDNS_STATUS_OK) {
		ldns_edns_option_list *l = ldns_pkt_edns_get_option_list(pkt);
		if (l) {
			ldns_edns_option_list *c = ldns_edns_option_list_clone(l);
			ldns_edns_option_list_deep_free(c);
		}
		ldns_pkt_free(pkt);
	}
	free(w);
	return 0;
}
