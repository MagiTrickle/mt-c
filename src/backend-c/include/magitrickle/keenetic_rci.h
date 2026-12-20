/* Read-only Keenetic RCI integration. No CLI processes or private HTTP client.
 * Compiled only for Entware _kn, using the existing libcurl/cJSON dependencies. */
#ifndef MAGITRICKLE_KEENETIC_RCI_H
#define MAGITRICKLE_KEENETIC_RCI_H
#ifdef MT_ENTWARE_KN
#include <stddef.h>
#include <stdatomic.h>
#include "magitrickle/keenetic_ifstate.h"
#define MT_KN_RCI_BASE_URL "http://127.0.0.1:79"
/* Optional default credential: MT_APP_STATE_DIR/keenetic-rci.token. The
 * MT_KN_RCI_TOKEN_FILE environment variable selects a required private file,
 * never an inline token. Read per request, owner-only regular file, no symlink.
 * A configured/observed credential never falls back to anonymous requests.
 * Credentials are sent only to the exact MT_KN_RCI_BASE_URL origin. Repeated
 * 401 credentials / 403 endpoints are suppressed by a bounded shared cache;
 * replacement credentials work without a restart. See docs/keenetic-rci-auth.md.
 * No proxy inheritance or redirects. 500ms connect/2s total HTTP timeout per call;
 * caller supplies a body limit and frees the successful response. Outputs are
 * empty on any error. Only worker threads call this synchronous primitive. */
mt_err_t mt_kn_rci_request(const char *url, const char *post, size_t limit,
                            const atomic_bool *stop, char **body, size_t *length);
/* RCI response order matches request order; the firmware does not echo IDs. */
char *mt_kn_build_system_name_request(const mt_kn_ifinfo_t *items, size_t count);
#endif
#endif
