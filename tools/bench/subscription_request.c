/* Keep private request helpers from the two HTTP handlers in separate TUs. */
#include "api/subscriptions_api.c"

mt_err_t bench_subscription_request(mt_app_t *app, const cJSON *body,
                                    const mt_subscription_t *old, mt_subscription_t **out)
{
    const char *message = NULL;
    mt_err_t err = subscription_from_req(app, body, old, out, &message);
    return err != MT_OK ? err : mt_sub_rules_fix_ids((*out)->rules, (*out)->n_rules);
}
