/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <assert.h>
#include <stdio.h>
#include "../../drivers/NativeTouchID/FingerprintPolicy.h"
#include "../../drivers/NativeTouchID/sheng_auth_policy.h"
int main(void) {
    uid_t uid=0;
    assert(!fp_owner_parse("501\n",&uid) && uid==501);
    assert(!fp_owner_parse("502",&uid) && uid==502);
    const char *bad[]={"0","-1","501\njunk","","501x"," 501","4294967295","9999999999999999999999999"};
    for(unsigned i=0;i<sizeof bad/sizeof bad[0];++i) assert(fp_owner_parse(bad[i],&uid));
    struct stat st={0};st.st_mode=S_IFREG|0600;st.st_uid=0;st.st_nlink=1;
    assert(fp_owner_metadata(&st));st.st_mode=S_IFREG|0644;assert(!fp_owner_metadata(&st));
    st.st_mode=S_IFREG|0600;st.st_uid=501;assert(!fp_owner_metadata(&st));
    st.st_uid=0;st.st_nlink=2;assert(!fp_owner_metadata(&st));
    st.st_nlink=1;st.st_mode=S_IFLNK|0600;assert(!fp_owner_metadata(&st));
    // The login page (loginwindow, uid 0), nobody, or another user's session: the password comes first.
    assert(!sheng_password_was_given(false,0,501) && !sheng_password_was_given(true,0,501));
    assert(!sheng_password_was_given(true,502,501) && !sheng_password_was_given(true,0,0));
    assert(sheng_password_was_given(true,501,501));
    const uint32_t unlocked=SHENG_AKS_FLAG_BEEN_UNLOCKED;
    assert(sheng_sks_lockout_state(true,unlocked,false,0,false,true,true)==SHENG_SKS_BEFORE_FIRST);
    assert(sheng_sks_lockout_state(true,0,true,0,false,true,true)==SHENG_SKS_BEFORE_FIRST);
    assert(sheng_sks_lockout_state(true,unlocked,true,0,false,true,true)==(SHENG_SKS_UNLOCK_AVAILABLE|SHENG_SKS_APPLE_PAY));
    assert(sheng_sks_lockout_state(true,unlocked,true,0,true,true,true)==SHENG_SKS_BIO_LOCKOUT);
    puts("PASS fingerprint policy: owner UID parsing, root/private/regular/single-link policy metadata, password before the first finger");
}
