#include "greatest.h"

#include "magitrickle/log.h"
#include "magitrickle/restore_diagnostic.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static size_t collect_log(char *dst, size_t cap, const char *transcript,
                          const char *stderr_message)
{
    int fds[2];
    if (pipe(fds) != 0) { return 0; }
    mt_log_level_t old_level = mt_log_level();
    mt_log_set_level(MT_LOG_ERROR);
    mt_log_set_fd(fds[1]);
    mt_ipt_log_restore_context("iptables-restore", (const uint8_t *)transcript,
                               strlen(transcript), (const uint8_t *)stderr_message,
                               strlen(stderr_message));
    mt_log_set_fd(STDOUT_FILENO);
    mt_log_set_level(old_level);
    close(fds[1]);
    size_t used = 0;
    ssize_t got;
    while (used < cap - 1 && (got = read(fds[0], dst + used, cap - 1 - used)) > 0) {
        used += (size_t)got;
    }
    close(fds[0]);
    dst[used] = '\0';
    return used;
}

TEST prints_exact_failed_command_and_table(void)
{
    const char *transcript = "*filter\n:FORWARD - [0:0]\n"
                             "-A FORWARD -j MT_EXAMPLE\n"
                             "-A MT_EXAMPLE -m set --match-set mt_x_4 dst -j ACCEPT\n"
                             "COMMIT\n";
    char logbuf[4096];
    ASSERT(collect_log(logbuf, sizeof(logbuf), transcript,
                       "iptables-restore: line 4 failed") > 0);
    ASSERT(strstr(logbuf, "table=filter reported_line=4") != NULL);
    ASSERT(strstr(logbuf, "input 4 (failed): -A MT_EXAMPLE -m set") != NULL);
    ASSERT(strstr(logbuf, "input 3: -A FORWARD") != NULL);
    PASS();
}

TEST skips_invalid_or_unlocated_stderr(void)
{
    const char *transcript = "*filter\nCOMMIT\n";
    char logbuf[4096];
    ASSERT_EQ(0u, collect_log(logbuf, sizeof(logbuf), transcript,
                               "iptables-restore: unknown error"));
    ASSERT_EQ(0u, collect_log(logbuf, sizeof(logbuf), transcript,
                               "iptables-restore: line 0 failed"));
    ASSERT_EQ(0u, collect_log(logbuf, sizeof(logbuf), transcript,
                               "iptables-restore: line 9999999999999999999999999 failed"));
    PASS();
}

TEST bounds_and_sanitizes_malformed_script_line(void)
{
    char transcript[512] = "*nat\n";
    size_t len = strlen(transcript);
    transcript[len++] = '-';
    for (size_t i = 0; i < 310; i++) { transcript[len++] = i == 3 ? '\r' : 'X'; }
    transcript[len++] = '\n';
    transcript[len] = '\0';
    char logbuf[4096];
    ASSERT(collect_log(logbuf, sizeof(logbuf), transcript, "line 2 failed") > 0);
    ASSERT(strstr(logbuf, "input 2 (failed): -XXX?X") != NULL);
    ASSERT(strlen(logbuf) < 900);
    PASS();
}

TEST context_follows_current_table(void)
{
    const char *transcript = "*filter\n-A FORWARD -j ACCEPT\nCOMMIT\n"
                             "*mangle\n-A PREROUTING -j MARK --set-mark 1\nCOMMIT\n";
    char logbuf[4096];
    ASSERT(collect_log(logbuf, sizeof(logbuf), transcript, "line 5 failed") > 0);
    ASSERT(strstr(logbuf, "table=mangle reported_line=5") != NULL);
    ASSERT(collect_log(logbuf, sizeof(logbuf), transcript, "line 3 failed") > 0);
    ASSERT(strstr(logbuf, "table=filter reported_line=3") != NULL);
    PASS();
}

TEST only_explicit_missing_conntrack_diagnostics_allow_fallback(void)
{
    const char *missing[] = {
        "iptables-restore v1.4.21: Couldn't load match `conntrack':No such file or directory\n",
        "ip6tables-restore: Couldn't load match 'conntrack': Operation not supported\n",
        "iptables-restore: Couldn't load match \"conntrack\": not found\n",
        "iptables-restore: Couldn't find match `conntrack'\n",
        "iptables-restore: Couldn't find match 'conntrack'\n",
        "iptables-restore: unknown option \"--ctorigdstport\"\n",
        "ip6tables-restore: unrecognized option '--ctdir'\n",
    };
    for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); i++) {
        ASSERT(mt_ipt_restore_lacks_conntrack(NULL, 0, (const uint8_t *)missing[i], strlen(missing[i])));
    }
    const char *unrelated[] = {
        "iptables-restore: line 7 failed\n",
        "iptables-restore: No chain/target/match by that name\n",
        "iptables-restore: Couldn't load match `set':No such file or directory\n",
        "iptables-restore: Couldn't load target `NFQUEUE':No such file or directory\n",
        "iptables-restore: Couldn't load match `conntrack':Permission denied\n",
        "iptables-restore: Couldn't load match `conntrack':Device or resource busy\n",
        "iptables-restore: conntrack: Bad ctstate `REPLYY'\n",
        "iptables-restore: --ctorigdstport requires an argument\n",
        "iptables-restore: unknown option '--other'\n",
        "iptables-restore: unknown option '--ctorigdstport-typo'\n",
        "iptables-restore: unknown option '--ctdirection'\n",
        "--ctorigdstport 53\niptables-restore: unknown option '--other'\n",
        "Warning: Extension conntrack revision 3 not supported, missing kernel module?\n"
        "iptables-restore: line 7 failed\n",
    };
    for (size_t i = 0; i < sizeof(unrelated) / sizeof(unrelated[0]); i++) {
        ASSERT_FALSE(mt_ipt_restore_lacks_conntrack(NULL, 0, (const uint8_t *)unrelated[i], strlen(unrelated[i])));
    }
    PASS();
}

TEST optional_match_diagnostics_are_bounded_and_need_no_nul(void)
{
    const uint8_t missing[] = "unknown option '--ctorigdstport'";
    ASSERT(mt_ipt_restore_lacks_conntrack(NULL, 0, missing, sizeof(missing) - 1));
    ASSERT_FALSE(mt_ipt_restore_lacks_conntrack(NULL, 0, NULL, 0));
    ASSERT_FALSE(mt_ipt_restore_lacks_conntrack(NULL, 0, missing, 0));
    char oversized[5000]; memset(oversized, ' ', sizeof(oversized));
    memcpy(oversized, missing, sizeof(missing) - 1);
    ASSERT_FALSE(mt_ipt_restore_lacks_conntrack(NULL, 0, (const uint8_t *)oversized, sizeof(oversized)));
    memset(oversized, '\n', sizeof(oversized));
    memcpy(oversized + 4080, missing, sizeof(missing) - 1);
    ASSERT_FALSE(mt_ipt_restore_lacks_conntrack(NULL, 0, (const uint8_t *)oversized, sizeof(oversized)));
    PASS();
}

TEST missing_kernel_match_requires_exact_optional_rule_failure(void)
{
    const char *input = "*mangle\n:MT_DNSQ - [0:0]\n"
                        "-A MT_DNSQ -p udp --sport 53 -j NFQUEUE --queue-num 3553 --queue-bypass\n"
                        "-A MT_DNSQ -p udp -m conntrack --ctdir REPLY --ctorigdstport 53 -j NFQUEUE --queue-num 3553 --queue-bypass\n"
                        "-A MT_DNSQ -p tcp -m conntrack --ctdir REPLY --ctorigdstport 53 -j NFQUEUE --queue-num 3553 --queue-bypass\n"
                        "COMMIT\n";
    const char *errors[] = {
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n"
        "iptables-restore: line 4 failed\n",
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n"
        "iptables-nft-restore: line 5: RULE_APPEND failed (No such file or directory): rule in chain MT_DNSQ\n",
    };
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        ASSERT(mt_ipt_restore_lacks_conntrack((const uint8_t *)input, strlen(input),
                                            (const uint8_t *)errors[i], strlen(errors[i])));
    }
    const char *unattributed[] = {
        "iptables-restore: line 4 failed\n",
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n",
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n"
        "iptables-restore: line 3 failed\n",
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n"
        "iptables-restore: line 6 failed\n",
        "Warning: Extension conntrack revision 3 not supported, missing kernel module?\n"
        "iptables-restore: line 4 failed\n",
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n"
        "iptables-restore: line 4: RULE_APPEND failed (Permission denied)\n",
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n"
        "iptables-restore: line 4: RULE_APPEND failed (Operation not permitted)\n",
        "Warning: Extension conntrack revision 0 not supported, missing kernel module?\n"
        "iptables-restore: line 4 failed: holding the xtables lock\n",
    };
    for (size_t i = 0; i < sizeof(unattributed) / sizeof(unattributed[0]); i++) {
        ASSERT_FALSE(mt_ipt_restore_lacks_conntrack((const uint8_t *)input, strlen(input),
                                                  (const uint8_t *)unattributed[i], strlen(unattributed[i])));
    }
    const char *other_rule = "*mangle\n:MT_DNSQ - [0:0]\n-A MT_DNSQ -j RETURN\n"
        "-A MT_OTHER -p udp -m conntrack --ctdir REPLY --ctorigdstport 53 -j NFQUEUE --queue-num 3553 --queue-bypass\nCOMMIT\n";
    ASSERT_FALSE(mt_ipt_restore_lacks_conntrack((const uint8_t *)other_rule, strlen(other_rule),
                                              (const uint8_t *)errors[0], strlen(errors[0])));
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(prints_exact_failed_command_and_table);
    RUN_TEST(skips_invalid_or_unlocated_stderr);
    RUN_TEST(bounds_and_sanitizes_malformed_script_line);
    RUN_TEST(context_follows_current_table);
    RUN_TEST(only_explicit_missing_conntrack_diagnostics_allow_fallback);
    RUN_TEST(optional_match_diagnostics_are_bounded_and_need_no_nul);
    RUN_TEST(missing_kernel_match_requires_exact_optional_rule_failure);
    GREATEST_MAIN_END();
}
