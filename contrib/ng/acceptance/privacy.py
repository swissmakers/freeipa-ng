from ipalib import api
from ipapython.dn import DN
import ldap
import requests
import subprocess
import os
from datetime import datetime, timezone

if not os.path.exists('/run/.containerenv'):
    raise RuntimeError('Run only inside the disposable acceptance container')
api.bootstrap(in_server=True, context='server')
if api.env.realm != 'REVIEW.TEST':
    raise RuntimeError('Acceptance requires its isolated REVIEW.TEST realm')
api.finalize()
api.Backend.ldap2.connect(autobind=True)
password = 'ReviewOnly-2026-User'
if os.environ.get('PRIVACY_VERIFY_ONLY') != '1':
    for uid in ('alice', 'bob', 'reader'):
        api.Command.user_add(uid, givenname=uid, sn='Review', userpassword=password)
        api.Command.user_mod(uid, krbpasswordexpiration=datetime(2030, 1, 1, tzinfo=timezone.utc))
    api.Command.group_add('custom-app-users')
    api.Command.group_add_member('custom-app-users', user=['alice','bob'])
    api.Command.role_add_member('LDAP Reader', user=['reader'])
    api.Command.role_add('Basic User')
    api.Command.role_add_member('Basic User', user=['alice'])
base=str(api.env.basedn)
url='ldap://'+api.env.host

def connect(uid=None):
    c=ldap.initialize(url)
    c.set_option(ldap.OPT_X_TLS_CACERTFILE, '/etc/ipa/ca.crt')
    c.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
    c.start_tls_s()
    c.simple_bind_s('uid='+uid+',cn=users,cn=accounts,'+base if uid else '', password if uid else '')
    return c

anon=connect()
assert anon.search_s('',ldap.SCOPE_BASE,'(objectclass=*)',['namingContexts'])
try:
    rows=anon.search_s(base,ldap.SCOPE_SUBTREE,'(uid=*)',['uid','mail'])
except ldap.LDAPError:
    rows=[]
assert not rows, rows
print('PASS anonymous directory data blocked; RootDSE discovery available')

alice=connect('alice')
rows=alice.search_s('cn=users,cn=accounts,'+base,ldap.SCOPE_SUBTREE,'(uid=*)',['uid','mail'])
assert {attrs['uid'][0].decode() for dn,attrs in rows}=={'alice'}, rows
try:
    rows=alice.search_s('uid=bob,cn=users,cn=accounts,'+base,ldap.SCOPE_BASE,'(objectclass=*)',['*'])
except ldap.NO_SUCH_OBJECT:
    rows=[]
assert not rows, rows
print('PASS ordinary custom-group member can read only own user, including direct DN lookup')
try:
    alice.modify_s('cn=admins,cn=groups,cn=accounts,'+base,[(ldap.MOD_ADD,'member',[('uid=alice,cn=users,cn=accounts,'+base).encode()])])
except ldap.INSUFFICIENT_ACCESS:
    print('PASS direct LDAP self-elevation blocked')
else:
    raise AssertionError('self-elevation allowed')
reader=connect('reader')
rows=reader.search_s('cn=users,cn=accounts,'+base,ldap.SCOPE_SUBTREE,'(uid=bob)',['uid'])
assert rows and rows[0][1]['uid']==[b'bob'], rows
print('PASS explicit LDAP Reader can search other users')

session=requests.Session()
origin='https://'+api.env.host+'/ipa'
response=session.post(origin+'/session/login_password',data={'user':'alice','password':password},headers={'Referer':origin},verify='/etc/ipa/ca.crt')
assert response.status_code==200,(response.status_code,response.text)
def rpc(method,args,options):
    r=session.post(origin+'/session/json',json={'method':method,'params':[args,options],'id':1},headers={'Referer':origin},verify='/etc/ipa/ca.crt')
    r.raise_for_status()
    return r.json()
assert rpc('whoami',[],{})['result']['has_management_role'] is False
result=rpc('user_find',[],{'all':True})
assert not result['error'],result
assert {r['uid'][0] for r in result['result']['result']}=={'alice'},result
assert rpc('user_show',['bob'],{'all':True})['error'], 'user_show exposed bob'
result=rpc('group_add_member',['custom-app-users'],{'user':['reader']})
assert result['error'] or result['result']['completed']==0,result
own=rpc('user_show',['alice'],{})['result']['result']
shell='/bin/sh' if own.get('loginshell') == ['/bin/bash'] else '/bin/bash'
result=rpc('user_mod',['alice'],{'loginshell':shell})
assert not result['error'],result
print('PASS JSON-RPC other-user search/show and group changes blocked; own profile edit works')
api.Command.pwpolicy_mod('global_policy', krbminpwdlife=0)
changed='ReviewOnly-2026-Changed'
result=rpc('passwd',['alice'],{'current_password':password,'password':changed})
assert not result['error'],result
api.Command.user_mod('alice', userpassword=password)
api.Command.user_mod('alice', krbpasswordexpiration=datetime(2030, 1, 1, tzinfo=timezone.utc))
print('PASS own password change with current password')

if api.Command.kra_is_enabled()['result']:
    result=rpc('vault_add_internal',['privacy-vault'],{'ipavaulttype':'standard'})
    assert not result['error'],result
    result=rpc('vault_add_internal',['privacy-vault'],{'ipavaulttype':'standard','username':'bob'})
    assert result['error'],result
    result=rpc('vault_show',['privacy-vault'],{})
    assert not result['error'] and result['result']['result']['owner_user']==['alice'],result
    result=rpc('vault_del',['privacy-vault'],{})
    assert not result['error'],result
    print('PASS own vault create/read/delete and cross-user denial')
result=rpc('otptoken_add',[],{'type':'totp','description':'privacy test'})
assert not result['error'],result
uid=result['result']['result']['ipatokenuniqueid'][0]
assert not rpc('otptoken_del',[uid],{})['error']
print('PASS own OTP token creation and deletion')

os.environ['KRB5CCNAME']='FILE:/tmp/privacy-host.ccache'
subprocess.run(['kinit','-k'],check=True)
try:
    import ldap.sasl
    host=ldap.initialize(url)
    host.sasl_interactive_bind_s('',ldap.sasl.gssapi())
    rows=host.search_s('cn=users,cn=accounts,'+base,ldap.SCOPE_SUBTREE,'(uid=bob)',['uid','uidNumber'])
    assert rows and rows[0][1]['uid']==[b'bob'],rows
    print('PASS enrolled host can resolve users for NSS/SSSD')
finally:
    subprocess.run(['kdestroy'],check=True)
api.Backend.ldap2.disconnect()
