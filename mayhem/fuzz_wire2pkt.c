// DNS wire-format packet parser + re-serialisation round trip (wire2host.c, packet.c, edns.c, tsig).
#include <ldns/ldns.h>
#include <stdint.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ldns_pkt *pkt = NULL;
	if (ldns_wire2pkt(&pkt, data, size) != LDNS_STATUS_OK)
		return -1;

	char *str = ldns_pkt2str(pkt);
	free(str);

	ldns_pkt *clone = ldns_pkt_clone(pkt);
	ldns_pkt_free(clone);

	ldns_edns_option_list *opts = ldns_pkt_edns_get_option_list(pkt);
	if (opts) {
		ldns_edns_option_list *oc = ldns_edns_option_list_clone(opts);
		ldns_edns_option_list_deep_free(oc);
	}

	uint8_t *wire = NULL;
	size_t wlen = 0;
	if (ldns_pkt2wire(&wire, pkt, &wlen) == LDNS_STATUS_OK) {
		ldns_pkt *again = NULL;
		if (ldns_wire2pkt(&again, wire, wlen) == LDNS_STATUS_OK)
			ldns_pkt_free(again);
	}
	free(wire);
	ldns_pkt_free(pkt);
	return 0;
}
