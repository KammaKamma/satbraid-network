#!/usr/bin/env python3
"""Local SatBraid laboratory. Python standard library; Docker is the only service dependency."""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import datetime as dt
import hashlib
import html
import json
import os
from pathlib import Path
import queue
import random
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / '.satbraid-lab'
COMPOSE = ['docker', 'compose', '-p', 'satbraid-lab', '-f', str(ROOT / 'deploy/lab/compose.yml')]
RELAY_A, RELAY_B = 'ws://relay-a:7447', 'ws://relay-b:7447'
TOOLS = {'publish_offer', 'withdraw_offer', 'list_offers', 'search_offers',
         'send_negotiation_message', 'check_negotiation_messages'}


class Blocked(RuntimeError):
    pass


class Skipped(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def redact(text):
    text = re.sub(r'(?i)lnbcrt[a-z0-9]+', '[regtest-invoice]', str(text))
    return re.sub(r'(?i)(SATBRAID_NOSTR_SECRET=)[0-9a-f]+', r'\1[test-key]', text)


def execute(args, *, input=None, timeout=90, check=True, cwd=ROOT, env=None):
    try:
        result = subprocess.run([str(x) for x in args], input=input, capture_output=True,
                                text=True, encoding='utf-8', errors='replace', timeout=timeout,
                                cwd=cwd, env=env)
    except FileNotFoundError as exc:
        raise Blocked(f'Missing executable: {args[0]}') from exc
    if check and result.returncode:
        raise RuntimeError(redact(f'{args[0]} exited {result.returncode}: {result.stderr[-2500:]} {result.stdout[-2500:]}'))
    return result


def compose(*args, **kwargs):
    return execute(COMPOSE + list(args), **kwargs)


def eventually(action, timeout=45):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            return action()
        except (RuntimeError, AssertionError, subprocess.TimeoutExpired) as exc:
            last = exc
            time.sleep(.5)
    raise RuntimeError(f'Readiness deadline exceeded: {last}')


def probe(payload):
    result = compose('run', '--rm', '--no-deps', '-T', 'probe',
                     input=json.dumps(payload), timeout=40)
    return json.loads(result.stdout)


def query(url, filters):
    replies = probe({'mode': 'wire', 'url': url, 'message': ['REQ', 'lab', filters], 'until': 'EOSE'})
    require(any(x[0] == 'EOSE' for x in replies), 'Relay did not finish stored-event query')
    return [x[2] for x in replies if x[0] == 'EVENT']


def publish(url, event):
    replies = probe({'mode': 'wire', 'url': url, 'message': ['EVENT', event]})
    require(replies and replies[0][0] == 'OK', 'Missing publication acknowledgement')
    return replies[0]


class Report:
    def __init__(self, suite, seed):
        self.id = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
        self.path = STATE / 'runs' / self.id
        self.path.mkdir(parents=True)
        self.suite, self.seed, self.results = suite, seed, []
        self.commit = execute(['git', 'rev-parse', 'HEAD'], check=False).stdout.strip()

    def case(self, name, action):
        start = time.monotonic()
        status, detail = 'passed', ''
        try:
            detail = action() or ''
        except Skipped as exc:
            status, detail = 'skipped', str(exc)
        except Blocked as exc:
            status, detail = 'blocked', str(exc)
        except Exception as exc:
            status, detail = 'failed', f'{type(exc).__name__}: {exc}'
        self.results.append(dict(name=name, status=status, detail=redact(detail),
                                 seconds=round(time.monotonic() - start, 3)))
        print(f'[{status.upper()}] {name}: {redact(detail)}', flush=True)
        self.save()
        return status == 'passed'

    def save(self):
        document = dict(run_id=self.id, suite=self.suite, seed=self.seed, commit=self.commit,
                        results=self.results, scope='Local test identities and regtest only')
        (self.path / 'report.json').write_text(json.dumps(document, indent=2), encoding='utf-8')
        counts = {status: sum(r['status'] == status for r in self.results)
                  for status in ('passed', 'failed', 'skipped', 'blocked')}
        rows = ''.join(f'<tr><td>{html.escape(r["name"])}</td><td>{r["status"]}</td>'
                       f'<td>{r["seconds"]}</td><td>{html.escape(r["detail"])}</td></tr>' for r in self.results)
        page = f'''<!doctype html><html lang="en"><meta charset="utf-8"><title>SatBraid local laboratory</title>
<style>body{{font:15px system-ui;max-width:1200px;margin:40px auto;padding:0 20px;color:#202428;background:#fafafa}}
table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:12px;border-bottom:1px solid #ddd;vertical-align:top}}
td:last-child{{white-space:pre-wrap;overflow-wrap:anywhere}}h1{{font-size:24px}}</style>
<h1>SatBraid local laboratory</h1><p>Run {self.id} · seed {self.seed} · commit {html.escape(self.commit)}</p>
<p>{html.escape(str(counts))}</p><p>Blocked and skipped cases are not evidence of success. Negotiation is not settlement.</p>
<table><thead><tr><th>Scenario</th><th>Status</th><th>Seconds</th><th>Evidence / failure</th></tr></thead><tbody>{rows}</tbody></table></html>'''
        (self.path / 'report.html').write_text(page, encoding='utf-8')
        suite = ET.Element('testsuite', name='satbraid-local-lab', tests=str(len(self.results)),
                           failures=str(counts['failed']), skipped=str(counts['skipped'] + counts['blocked']))
        for result in self.results:
            case = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
            if result['status'] == 'failed':
                ET.SubElement(case, 'failure', message=result['detail']).text = result['detail']
            elif result['status'] in ('blocked', 'skipped'):
                ET.SubElement(case, 'skipped', type=result['status'], message=result['detail'])
        ET.ElementTree(suite).write(self.path / 'junit.xml', encoding='utf-8', xml_declaration=True)
        STATE.mkdir(exist_ok=True)
        (STATE / 'latest.txt').write_text(self.id, encoding='utf-8')


class Agent:
    """A real MCP subprocess inside its own disposable container; no owner or wallet volume."""
    def __init__(self, report, label, secret=None, shared=None, relays=None):
        self.report, self.label = report, label
        self.path = shared or report.path / label
        self.path.mkdir(parents=True, exist_ok=True)
        self.name = 'satbraid-lab-' + report.id.lower() + '-' + label
        self.env = {'SATBRAID_MCP_STORE': '/agent/offers.json'}
        if secret:
            self.env['SATBRAID_NOSTR_SECRET'] = secret
        self.env['SATBRAID_NOSTR_RELAYS'] = ','.join(relays or [RELAY_A, RELAY_B])
        self.process = None
        self.counter = 0

    def start(self):
        args = COMPOSE + ['run', '--rm', '--no-deps', '-T', '--name', self.name,
                          '-v', f'{self.path.resolve()}:/agent']
        for key, value in self.env.items():
            args += ['-e', f'{key}={value}']
        args += ['agent']
        self.log = (self.report.path / f'{self.label}.stderr.log').open('a', encoding='utf-8')
        self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=self.log, text=True, encoding='utf-8', bufsize=1)
        self.lines = queue.Queue()
        def read():
            for line in self.process.stdout:
                self.lines.put(line)
            self.lines.put(None)
        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()
        try:
            response = self.rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                                               'clientInfo': {'name': 'satbraid-lab', 'version': '1'}})
            require('result' in response, 'MCP initialize failed')
            self.notify('notifications/initialized')
        except Exception:
            self.close()
            raise
        return self

    def notify(self, method):
        self.process.stdin.write(json.dumps({'jsonrpc': '2.0', 'method': method}) + '\n')
        self.process.stdin.flush()

    def rpc(self, method, params=None):
        self.counter += 1
        request = dict(jsonrpc='2.0', id=self.counter, method=method)
        if params is not None:
            request['params'] = params
        self.process.stdin.write(json.dumps(request) + '\n')
        self.process.stdin.flush()
        try:
            line = self.lines.get(timeout=35)
        except queue.Empty as exc:
            raise RuntimeError('MCP response deadline exceeded') from exc
        require(line is not None, 'MCP subprocess exited before response; inspect stderr log')
        response = json.loads(line)
        require(response.get('id') == self.counter, 'MCP response id mismatch / stdout pollution')
        return response

    def tool(self, name, args=None, error=False):
        response = self.rpc('tools/call', {'name': name, 'arguments': args or {}})
        require('result' in response, f'MCP protocol error: {response}')
        result = response['result']
        require(bool(result.get('isError')) == error, f'Unexpected tool error status: {result}')
        return '\n'.join(item.get('text', '') for item in result.get('content', []))

    def close(self):
        if self.process is None:
            return
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        try:
            self.process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            execute(['docker', 'rm', '-f', self.name], check=False, timeout=20)
            self.process.kill()
            self.process.wait(timeout=10)
        self.reader.join(timeout=2)
        self.process.stdout.close()
        self.log.close()
        self.process = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.close()


class Laboratory:
    def __init__(self, report):
        self.report = report
        rng = random.Random(report.seed)
        self.secrets = [f'{rng.randrange(1, 2**128):064x}' for _ in range(3)]
        self.keys = []

    def ready(self):
        for url in (RELAY_A, RELAY_B):
            eventually(lambda: query(url, {'ids': ['0' * 64]}))
        self.keys = [probe({'mode': 'key', 'secret': key})['pubkey'] for key in self.secrets]

    def event(self, kind=1, content=None, created_at=None, tags=None):
        return probe(dict(mode='sign', secret=self.secrets[0], kind=kind,
                          content=content or self.report.id + uuid.uuid4().hex,
                          created_at=created_at or int(time.time()), tags=tags or []))

    def market(self):
        r = self.report
        def local():
            shared = r.path / 'shared'
            with Agent(r, 'local-a', shared=shared) as a, Agent(r, 'local-b', shared=shared) as b:
                catalog = {x['name'] for x in a.rpc('tools/list')['result']['tools']}
                require(catalog == TOOLS, f'Update coverage manifest for tool catalog change: {catalog ^ TOOLS}')
                args = dict(offering_party_hex=self.keys[0], description='lab shared offer', price_msat=50000)
                text = a.tool('publish_offer', args)
                offer_id = re.search(r'offer ([0-9a-f]{64})', text).group(1)
                require(offer_id in b.tool('search_offers', {'query': 'shared'}), 'Cross-process shared-store offer missing')
                require(offer_id not in b.tool('search_offers', {'query': 'absent-token'}), 'Search returned unrelated offer')
                a.tool('publish_offer', args)
                require(b.tool('list_offers').count(offer_id) == 1, 'Duplicate publication duplicated offer')
                a.tool('publish_offer', dict(args, price_msat=-1), error=True)
                a.tool('withdraw_offer', {'id_hex': offer_id})
                a.tool('withdraw_offer', {'id_hex': offer_id})
                require(offer_id not in b.tool('list_offers'), 'Shared-store withdrawal not visible')
            return 'All six tools inventoried; shared-store publish/search/list/withdraw, invalid input and idempotence checked.'
        r.case('market.shared_store', local)

        def concurrent_case():
            shared = r.path / 'concurrent'
            with contextlib.ExitStack() as stack:
                agents = [stack.enter_context(Agent(r, f'writer-{i}', shared=shared)) for i in range(3)]
                def write(i):
                    return agents[i % 3].tool('publish_offer', dict(offering_party_hex=self.keys[i % 3],
                        description=f'parallel-{i}', price_msat=i + 1))
                # One request in flight per MCP connection; concurrent processes contend on the same store.
                with concurrent.futures.ThreadPoolExecutor(3) as pool:
                    for batch in range(4):
                        list(pool.map(write, range(batch * 3, batch * 3 + 3)))
                text = agents[0].tool('list_offers')
                require(text.count('parallel-') == 12, 'Lost concurrent publication')
            with Agent(r, 'reader-restart', shared=shared) as reader:
                require(reader.tool('list_offers').count('parallel-') == 12, 'Offers lost after client restart')
            return '12 publications across 3 concurrent processes persisted through restart.'
        r.case('market.concurrent_restart', concurrent_case)

        def network():
            with Agent(r, 'seller', self.secrets[0]) as a, Agent(r, 'buyer', self.secrets[1]) as b:
                text = a.tool('publish_offer', dict(offering_party_hex=self.keys[0],
                    description=r.id, price_msat=50000))
                offer_id = re.search(r'offer ([0-9a-f]{64})', text).group(1)
                require(offer_id in b.tool('search_offers', {'query': r.id}), 'Offer not transmitted via real Nostr relay')
                self.network_offer = offer_id
            return 'Independent containers and stores; buyer discovered seller offer through Nostr.'
        if r.case('market.nostr_discovery', network):
            def withdrawal():
                with Agent(r, 'seller', self.secrets[0]) as a, Agent(r, 'buyer', self.secrets[1]) as b:
                    a.tool('withdraw_offer', {'id_hex': self.network_offer})
                    require(self.network_offer not in b.tool('search_offers', {'query': r.id}),
                            'PRODUCT GAP: withdraw_offer is local-only; remote buyer still sees withdrawn offer')
            r.case('market.nostr_withdrawal', withdrawal)

    def nostr(self):
        r = self.report
        def messages():
            with Agent(r, 'dm-a', self.secrets[0]) as a, Agent(r, 'dm-b', self.secrets[1]) as b, Agent(r, 'dm-c', self.secrets[2]) as c:
                ref = '12' * 32
                variants = [
                    ('invite', dict(inviting_party_hex=self.keys[0], message=r.id)),
                    ('quote', dict(offer_id_hex=ref, quoting_party_hex=self.keys[0], amount_msat=50000)),
                    ('counter', dict(responds_to_hex=ref, countering_party_hex=self.keys[0], amount_msat=45000)),
                    ('accept', dict(ref_type='offer', ref_id_hex=ref, party_hex=self.keys[0])),
                    ('withdraw', dict(ref_type='offer', ref_id_hex=ref, party_hex=self.keys[0]))]
                for kind, args in variants:
                    sent = a.tool('send_negotiation_message', dict(args, message_type=kind, recipient_hex=self.keys[1]))
                    require('accepted by 2/2' in sent, f'{kind} not accepted by both relays: {sent}')
                received = b.tool('check_negotiation_messages')
                for kind, _ in variants:
                    require(kind in received, f'Missing {kind} at recipient')
                require(self.keys[0] in received and r.id in received, 'Sender or message content changed')
                require(c.tool('check_negotiation_messages') == 'No negotiation messages.', 'Private inbox leaked to C')
                wraps = query(RELAY_A, {'kinds': [1059], '#p': [self.keys[1]]})
                require(len(wraps) >= 5, 'Gift wraps absent from relay')
                for event in wraps:
                    require(r.id not in event['content'], 'Plaintext invitation visible at relay')
                require(probe(dict(mode='open', secret=self.secrets[1], event=wraps[0]))['opened'], 'Recipient cannot decrypt')
                require(not probe(dict(mode='open', secret=self.secrets[2], event=wraps[0]))['opened'], 'C decrypted B gift wrap')
                a.tool('send_negotiation_message', {'message_type': 'invite', 'recipient_hex': 'bad'}, error=True)
                # Reading twice intentionally repeats messages today, without any settlement effects.
                require(b.tool('check_negotiation_messages') == received, 'Repeated inbox read changed stored messages')
            return 'Five negotiation variants; 2/2 relays; three isolated clients; recipient-only decryption. Inbox replay is read-only.'
        r.case('nostr.private_negotiation', messages)

        def wire():
            event = self.event()
            require(publish(RELAY_A, event)[2] is True, 'Valid event rejected')
            require(publish(RELAY_A, event)[2] is True, 'Idempotent duplicate rejected')
            require(len(query(RELAY_A, {'ids': [event['id']]})) == 1, 'Duplicate event stored twice')
            for field, value in [('content', 'tampered'), ('id', '00' * 32), ('sig', '00' * 64)]:
                require(publish(RELAY_A, dict(event, **{field: value}))[2] is False, f'Tampered {field} accepted')
            require(query(RELAY_A, {'authors': [self.keys[2]], 'ids': [event['id']]}) == [], 'Author filter leaked unrelated event')
            return 'Real wire: signatures, ids, tampering, duplicate publication, author/id filters and EOSE.'
        r.case('nostr.wire_validation', wire)

        def kinds():
            stamp = int(time.time())
            for kind in (0, 10001, 30001):
                tags = [['d', r.id]] if kind == 30001 else []
                old, new = self.event(kind, 'old-' + r.id, stamp, tags), self.event(kind, 'new-' + r.id, stamp + 1, tags)
                for event in (old, new, old):
                    publish(RELAY_A, event)
                events = query(RELAY_A, {'kinds': [kind], 'authors': [self.keys[0]]})
                require(new['id'] in [e['id'] for e in events] and old['id'] not in [e['id'] for e in events], 'Replacement ordering wrong')
            transient = self.event(20001)
            publish(RELAY_A, transient)
            require(query(RELAY_A, {'ids': [transient['id']]}) == [], 'Ephemeral event persisted')
            return 'Replaceable/addressable ordering and ephemeral non-storage verified.'
        r.case('nostr.kind_semantics', kinds)

        def live():
            event = self.event(20001)
            result = probe(dict(mode='live', url=RELAY_A, event=event, after_close=event))
            require(result['ack'][2] and result['received'][2]['id'] == event['id'], 'Live subscription missed event')
            require(result['barrier'][0] == 'EOSE' and result['closed'], 'CLOSE did not stop subscription delivery')
            return 'Live ephemeral delivery and CLOSE round-trip barrier verified.'
        r.case('nostr.live_subscription_close', live)

    def failures(self):
        r = self.report
        def restart():
            event = self.event()
            require(publish(RELAY_A, event)[2], 'Publication failed before restart')
            compose('kill', '-s', 'SIGKILL', 'relay-a')
            compose('up', '-d', '--no-deps', 'relay-a')
            eventually(lambda: query(RELAY_A, {'ids': [event['id']]}))
            require(query(RELAY_A, {'ids': [event['id']]}) == [event], 'Acknowledged event lost on abrupt restart')
            return 'SIGKILL after acknowledged publication; persistent event recovered.'
        r.case('failures.relay_crash_recovery', restart)

        def failover():
            compose('stop', 'relay-a')
            try:
                with Agent(r, 'failover-a', self.secrets[0]) as a, Agent(r, 'failover-b', self.secrets[1]) as b:
                    sent = a.tool('send_negotiation_message', dict(message_type='invite', recipient_hex=self.keys[1],
                        inviting_party_hex=self.keys[0], message='failover-' + r.id))
                    require('accepted by 1/2' in sent, 'Unavailable relay not accurately reported')
                    require('failover-' + r.id in b.tool('check_negotiation_messages'), 'Healthy relay did not deliver')
            finally:
                compose('up', '-d', '--no-deps', 'relay-a')
                eventually(lambda: query(RELAY_A, {'ids': ['0' * 64]}))
            return 'One relay offline; message delivered by surviving relay; stopped relay restored.'
        r.case('failures.one_relay_offline', failover)

        def malformed():
            replies = probe(dict(mode='wire', url=RELAY_A, raw='not-json', until='NOTICE'))
            require(replies[0][0] == 'NOTICE', 'Malformed JSON not rejected')
            require(query(RELAY_A, {'ids': ['0' * 64]}) == [], 'Relay unavailable after malformed client')
            with Agent(r, 'bad-client') as a:
                a.process.stdin.write('not-json\n')
                a.process.stdin.flush()
                require(a.rpc('ping')['result'] == {}, 'MCP crashed or polluted stdout after malformed JSON')
                a.tool('publish_offer', dict(offering_party_hex=self.keys[0], description='x' * 1_100_000, price_msat=1), error=True)
                require(a.rpc('ping')['result'] == {}, 'MCP failed after oversized offer')
            return 'Relay and MCP survive malformed input; oversized offer rejected.'
        r.case('failures.malformed_clients', malformed)

        def corrupted():
            path = r.path / 'corrupt'
            path.mkdir()
            (path / 'offers.json').write_text('{truncated', encoding='utf-8')
            with Agent(r, 'corrupt-client', shared=path) as a:
                raise AssertionError('Corrupt persistence was silently accepted')
        def corrupted_checked():
            try:
                corrupted()
            except AssertionError as exc:
                require('exited before response' in str(exc), str(exc))
                return 'MCP fails closed on corrupt persisted store; container cleaned up.'
        r.case('failures.corrupt_store', corrupted_checked)

    def load(self):
        r = self.report
        def run():
            with contextlib.ExitStack() as stack:
                clients = [stack.enter_context(Agent(r, f'load-{i}', self.secrets[i % 3])) for i in range(6)]
                def worker(i):
                    for n in range(10):
                        clients[i].tool('publish_offer', dict(offering_party_hex=self.keys[i % 3],
                            description=f'{r.id}-load-{i}-{n}', price_msat=1))
                with concurrent.futures.ThreadPoolExecutor(6) as pool:
                    list(pool.map(worker, range(6)))
                result = clients[0].tool('search_offers', {'query': r.id + '-load-'})
                require(result.count(r.id + '-load-') == 60, 'Concurrent network publication lost offers')
                stats = execute(['docker', 'stats', '--no-stream', '--format', '{{json .}}'] +
                    [client.name for client in clients]).stdout
                (r.path / 'load-stats.jsonl').write_text(stats, encoding='utf-8')
            return '60 offers / 6 concurrent isolated clients; Docker resource snapshot saved. Bounded smoke load, not capacity certification.'
        r.case('load.concurrent_network_offers', run)


def btc(*args):
    output = compose('exec', '-T', 'bitcoin', 'bitcoin-cli', '-regtest', '-rpcuser=satbraid-lab',
                     '-rpcpassword=disposable-regtest-only', *args).stdout.strip()
    try:
        return json.loads(output)
    except json.JSONDecodeError:
        return output


def cln(service, *args):
    return json.loads(compose('exec', '-T', service, 'lightning-cli', '--network=regtest', *args).stdout)


def payments(report):
    def provision():
        compose('--profile', 'payments', 'up', '-d', 'bitcoin')
        eventually(lambda: btc('getblockchaininfo'), timeout=90)
        wallets = btc('listwallets')
        if 'lab' not in wallets:
            listed = [x['name'] for x in btc('listwalletdir')['wallets']]
            btc('loadwallet' if 'lab' in listed else 'createwallet', 'lab')
        address = btc('-rpcwallet=lab', 'getnewaddress')
        btc('-rpcwallet=lab', 'generatetoaddress', '110', address)
        compose('--profile', 'payments', 'up', '-d', 'payer', 'payee')
        eventually(lambda: cln('payer', 'getinfo'), timeout=90)
        peer = eventually(lambda: cln('payee', 'getinfo'), timeout=90)['id']
        channels = cln('payer', 'listpeerchannels')['channels']
        if not any(x['state'] == 'CHANNELD_NORMAL' for x in channels):
            deposit = cln('payer', 'newaddr')['bech32']
            btc('-rpcwallet=lab', 'sendtoaddress', deposit, '1')
            btc('-rpcwallet=lab', 'generatetoaddress', '6', address)
            def funded():
                require(any(x.get('status') == 'confirmed' for x in cln('payer', 'listfunds')['outputs']), 'CLN waiting for confirmed funding')
            eventually(funded, timeout=90)
            cln('payer', 'connect', peer, 'payee', '9735')
            cln('payer', 'fundchannel', peer, '1000000')
            btc('-rpcwallet=lab', 'generatetoaddress', '6', address)
        def active():
            require(any(x['state'] == 'CHANNELD_NORMAL' for x in cln('payer', 'listpeerchannels')['channels']), 'Channel not active')
        eventually(active, timeout=90)
        return 'Bitcoin regtest + two CLN nodes; funded active local channel; no published RPC ports.'
    if not report.case('payments.provision', provision):
        report.case('payments.settlement', lambda: (_ for _ in ()).throw(Blocked('Regtest provisioning failed')))
        return
    for manifest, test, binary, name, description in [
        ('lightning', 'cln_regtest', 'lab-cln', 'persistent_kernel_settles_real_cln_invoice_once_and_restores_success', 'SatBraid live regtest settlement'),
        ('kernel-host', 'approved_cln_regtest', 'lab-approved-cln', 'signed_approval_settles_once_through_separate_host_and_survives_restart', 'SatBraid live approved host settlement'),
        ('kernel-host', 'seller_settlement_regtest', 'lab-seller-settlement', 'seller_budget_holds_under_silence_and_opens_only_on_real_settlement', 'SatBraid live seller settlement')]:
        def settle(manifest=manifest, test=test, binary=binary, name=name, description=description):
            invoice = cln('payee', 'invoice', '50000', 'lab-' + uuid.uuid4().hex, description)['bolt11']
            result = compose('run', '--rm', '--no-deps', '-T', '-e', 'SATBRAID_CLN_BOLT11=' + invoice,
                'payment-tests', binary,
                '--ignored', '--exact', name,
                timeout=180)
            require('1 passed' in result.stdout and '0 failed' in result.stdout, 'Regtest did not execute exactly one passing test')
            (report.path / (test + '.log')).write_text(redact(result.stdout + result.stderr), encoding='utf-8')
            return 'Real regtest invoice settled through existing authorization path; restart/replay assertions passed.'
        report.case('payments.' + test, settle)


def gates(report, ui=False):
    manifests = [ROOT / 'Cargo.toml'] + sorted((ROOT / 'adapters').glob('*/Cargo.toml'))
    if ui:
        manifests = [ROOT / 'adapters/desktop/ui/src-tauri/Cargo.toml']
    for manifest in manifests:
        label = str(manifest.parent.relative_to(ROOT)) or 'kernel'
        for command, extra in [('fmt', ['--all', '--', '--check']),
                               ('clippy', ['--locked', '--workspace', '--all-targets', '--', '-D', 'warnings']),
                               ('test', ['--locked', '--workspace'])]:
            def check(manifest=manifest, command=command, extra=extra, label=label):
                result = execute(['cargo', command, '--manifest-path', manifest, *extra], timeout=1800, check=False)
                log = redact(result.stdout + result.stderr)
                (report.path / (label.replace('/', '-').replace('\\', '-') + '-' + command + '.log')).write_text(log, encoding='utf-8')
                require(result.returncode == 0, f'{command} failed; see saved log: {log[-1200:]}')
                return 'Passed; full output saved. Ignored/environment-tolerant Rust tests are not live system coverage.'
            report.case(f'gates.{label}.{command}', check)


def desktop(report):
    def native():
        result = execute(['cargo', 'test', '--locked', '--manifest-path', 'adapters/desktop/Cargo.toml'], timeout=900, check=False)
        (report.path / 'desktop-native.log').write_text(redact(result.stdout + result.stderr), encoding='utf-8')
        require(result.returncode == 0, 'Native desktop tests failed; inspect desktop-native.log')
        return 'Native policy/IPC/sandbox/gateway tests; not a GUI click-through.'
    report.case('desktop.native', native)
    report.case('desktop.economic_workflow', lambda: (_ for _ in ()).throw(Blocked('Desktop to wallet/kernel product integration is not implemented; no simulated settlement claim.')))
    report.case('desktop.native_window', lambda: (_ for _ in ()).throw(Blocked('Native Tauri click-through requires an available native UI automation driver; use deploy/lab/README.md acceptance checklist.')))


def models(report, allowed):
    for program in ('claude', 'codex'):
        def smoke(program=program):
            if not allowed:
                raise Skipped('Explicit --allow-models required; real model calls may use network and billing.')
            if not shutil.which(program):
                raise Blocked(f'{program} executable not installed')
            # Version detection never passes as a model execution test.
            version = execute([program, '--version']).stdout.strip()
            raise Blocked(f'{version}: isolated authenticated MCP harness invocation needs provider-specific setup; no credentials mounted into lab.')
        report.case('models.' + program, smoke)


def doctor(report):
    report.case('environment.docker', lambda: execute(['docker', 'version', '--format', '{{.Server.Os}}/{{.Server.Arch}}']).stdout.strip())
    report.case('environment.compose', lambda: compose('config', '--quiet').stdout or 'Compose configuration valid')
    report.case('environment.python', lambda: sys.version.split()[0])
    report.case('environment.rust', lambda: execute(['rustc', '--version']).stdout.strip())
    def image():
        result = execute(['docker', 'image', 'inspect', 'satbraid-lab:local'], check=False)
        if result.returncode:
            raise Blocked('Lab image not built yet: run up --build')
        return 'satbraid-lab:local available'
    report.case('environment.lab_image', image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['doctor', 'up', 'test', 'report', 'down', 'reset'])
    parser.add_argument('suite', nargs='?', default='all', choices=['all', 'market', 'nostr', 'failures', 'load', 'payments', 'gates', 'desktop', 'ui', 'models'])
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--allow-models', action='store_true')
    args = parser.parse_args()
    if args.action == 'report':
        latest = (STATE / 'latest.txt').read_text(encoding='utf-8').strip()
        print(STATE / 'runs' / latest / 'report.html')
        return 0
    STATE.mkdir(exist_ok=True)
    lock = STATE / 'operation.lock'
    try:
        handle = lock.open('x')
    except FileExistsError:
        raise Blocked('Another lab operation is active. If it crashed, verify no lab command is running before removing .satbraid-lab/operation.lock.')
    try:
        handle.write(str(os.getpid()))
        handle.close()
        if args.action in ('down', 'reset'):
            # Compose project scoping; no host filesystem deletion and no global Docker prune.
            command = ['--profile', 'payments', '--profile', 'tools', 'down', '--remove-orphans']
            if args.action == 'reset':
                command += ['--volumes']
            print(compose(*command, timeout=120).stdout)
            return 0
        report = Report(args.suite, args.seed)
        try:
            if args.action == 'doctor':
                doctor(report)
            elif args.action == 'up':
                def start():
                    if args.build:
                        compose('build', 'relay-a', timeout=2400)
                    compose('up', '-d', '--no-build', 'relay-a', 'relay-b')
                    Laboratory(report).ready()
                    return 'Two real relays ready on 127.0.0.1:17447 / 17448; internal network.'
                report.case('lab.start', start)
            else:
                suites = ['market', 'nostr', 'failures', 'load', 'payments', 'gates', 'desktop', 'ui', 'models'] if args.suite == 'all' else [args.suite]
                lab = Laboratory(report)
                network = any(s in suites for s in ('market', 'nostr', 'failures', 'load'))
                ready = not network or report.case('lab.ready', lab.ready)
                for suite in suites:
                    if suite in ('market', 'nostr', 'failures', 'load'):
                        if ready:
                            getattr(lab, suite)()
                        else:
                            report.case(suite, lambda: (_ for _ in ()).throw(Blocked('Laboratory not ready; run up --build')))
                    elif suite == 'payments':
                        payments(report)
                    elif suite in ('gates', 'ui'):
                        gates(report, ui=suite == 'ui')
                    elif suite == 'desktop':
                        desktop(report)
                    elif suite == 'models':
                        models(report, args.allow_models)
        finally:
            report.save()
            print(f'Report: {report.path / "report.html"}')
        if any(x['status'] == 'failed' for x in report.results):
            return 1
        return 2 if any(x['status'] == 'blocked' for x in report.results) else 0
    finally:
        lock.unlink(missing_ok=True)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Blocked, RuntimeError, OSError) as exc:
        print(redact(exc), file=sys.stderr)
        sys.exit(2)
