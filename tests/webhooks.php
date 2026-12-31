<?php

declare(strict_types=1);

use AuthZero\Event;
use AuthZero\Http\Request;
use AuthZero\Http\Response;
use AuthZero\Internal\Encoding;
use AuthZero\MemoryStore;
use AuthZero\Webhooks;

const DELIVERED = '{"id":"e1","type":"io.authzero.user.created.v1","subject":"user-1","time":"2026-12-31T10:00:00Z","data":{"email":"person@example.com"}}';

final readonly class Sender
{
    public string $secret;
    public string $public;
    public array $jwk;
    private string $pair;
    private string $bytes;

    public function __construct()
    {
        $this->bytes = random_bytes(32);
        $this->pair = sodium_crypto_sign_keypair();
        $key = sodium_crypto_sign_publickey($this->pair);
        $this->secret = 'whsec_' . base64_encode($this->bytes);
        $this->public = 'whpk_' . base64_encode($key);
        $this->jwk = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => Encoding::toBase64Url($key), 'use' => 'sig'];
    }

    public function delivery(string $id, int $at, string $body = DELIVERED): array
    {
        $message = "{$id}.{$at}.{$body}";
        $mac = base64_encode(hash_hmac('sha256', $message, $this->bytes, true));
        $signature = base64_encode(sodium_crypto_sign_detached($message, sodium_crypto_sign_secretkey($this->pair)));
        return ['webhook-id' => $id, 'webhook-timestamp' => (string) $at, 'webhook-signature' => "v2,AAAA v1,{$mac} v1a,{$signature}"];
    }
}

Tests::test('deliveries are verified', static function (): void {
    [$s, $stranger] = [new Sender(), new Sender()];
    $now = static fn (): int => START;
    foreach ([$s->secret, $s->public] as $key) {
        $w = new Webhooks(keys: [$stranger->secret, $stranger->public, $key], now: $now);
        $other = new Webhooks(keys: [$stranger->secret, $stranger->public], now: $now);
        $unsigned = array_diff_key($s->delivery('e2', START), ['webhook-signature' => '']);
        foreach ([
            ['a changed body', 'bad_signature', $w, $s->delivery('e1', START), DELIVERED . ' '],
            ['another ID', 'bad_signature', $w, ['webhook-id' => 'e3'] + $s->delivery('e2', START)],
            ['no signature', 'bad_signature', $w, $unsigned],
            ['no headers', 'bad_signature', $w, []],
            ['a time that is no number', 'bad_signature', $w, ['webhook-timestamp' => START . "\n"] + $s->delivery('e1', START)],
            ['another key', 'bad_signature', $other, $s->delivery('e1', START)],
            ['too old', 'timestamp_too_old', $w, $s->delivery('e1', START - 301)],
            ['too new', 'timestamp_too_new', $w, $s->delivery('e1', START + 301)],
            ['good', '', $w, $s->delivery('e1', START - 240)],
            ['again', 'duplicate_id', $w, $s->delivery('e1', START)],
            ['the next one, with lists', '', $w, array_map(static fn (string $v): array => [$v], array_change_key_case($s->delivery('e2', START), CASE_UPPER))],
        ] as $case) {
            [$name, $want, $by, $headers] = $case;
            same($want, codeOf(static fn () => $by->verify($headers, $case[4] ?? DELIVERED)), substr($key, 0, 5) . ", {$name}");
        }
    }
    foreach (['', 'whsec_', 'whsec_YWJj', 'whsk_AAAA', 'whpk_AAAA', substr($s->public, 5), "{$s->public}\n"] as $key) {
        fails(InvalidArgumentException::class, static fn () => new Webhooks(keys: [$key]), $key);
    }
    fails(InvalidArgumentException::class, static fn () => new Webhooks());
    fails(InvalidArgumentException::class, static fn () => new Webhooks(keySet: 'http://example.com/keys'));
});

Tests::test('published keys need no change after a rotation', static function (): void {
    [$first, $second] = [new Sender(), new Sender()];
    [$at, $loads, $down, $published, $n] = [START, 0, false, [$first], 0];
    $http = static function (Request $r) use (&$loads, &$down, &$published): Response {
        $loads++;
        return $down ? new Response(503) : json(['keys' => array_map(static fn (Sender $s): array => $s->jwk, $published)]);
    };
    $now = static function () use (&$at): int {
        return $at;
    };
    $w = new Webhooks(keySet: 'https://north.example.com/keys', http: $http, now: $now);
    $check = static function (Sender $s, string $want, int $wantLoads) use ($w, &$n, &$at, &$loads): void {
        $headers = $s->delivery('e' . ++$n, $at);
        same($want, codeOf(static fn () => $w->verify($headers, DELIVERED)));
        same($wantLoads, $loads);
    };
    $check($first, '', 1);
    $check($first, '', 1);
    $published = [$second, $first];
    $at += 60;
    $check($second, '', 2);
    $check($first, '', 2);
    $check(new Sender(), 'bad_signature', 2);
    $other = new Webhooks(keySet: 'https://north.example.com/keys', http: static fn (): Response => json(['keys' => [['use' => 'enc'] + $first->jwk]]), now: $now);
    same('bad_signature', codeOf(static fn () => $other->verify($first->delivery('e1', $at), DELIVERED)));
    $down = true;
    $at += 300;
    $check($second, '', 3);
    $at += 3600;
    same(true, str_starts_with(codeOf(static fn () => $w->verify($second->delivery('late', $at), DELIVERED)), 'another error'));
});

Tests::test('handling deliveries', static function (): void {
    $s = new Sender();
    $w = new Webhooks(keys: [$s->public], now: static fn (): int => START);
    [$got, $fails] = [[], true];
    $handle = static function (Event $event) use (&$got, &$fails): void {
        if ($fails) {
            throw new RuntimeException('the database is away');
        }
        $got[] = $event;
    };
    $send = static fn (string $id, string $signed = DELIVERED, ?string $body = null): int => $w->handle('POST', $s->delivery($id, START, $signed), $body ?? $signed, $handle)->status;
    same(500, $send('e1'));
    $fails = false;
    same([204, 204, 1], [$send('e1'), $send('e1'), count($got)]);
    same(['person@example.com', 'io.authzero.user.created.v1', 'user-1', '2026-12-31'], [$got[0]->data['email'], $got[0]->type, $got[0]->subject, $got[0]->time->format('Y-m-d')]);
    same(401, $send('e2', DELIVERED, DELIVERED . ' '));
    same(500, $send('e2', 'not JSON'));
    same(500, $send('e2', '{"id":5}'));
    same(204, $send('e2'));
    same([405, ['allow' => 'POST']], [$w->handle('GET', [], '', $handle)->status, $w->handle('GET', [], '', $handle)->headers]);
    same(400, $send('e3', str_repeat(' ', (1 << 20) + 1)));
    $away = new Webhooks(keySet: 'https://north.example.com/keys', http: static fn (): Response => new Response(500), now: static fn (): int => START);
    same(503, $away->handle('POST', $s->delivery('e4', START), DELIVERED, $handle)->status);
});

Tests::test('a delivery is not lost when the program ends early', static function (): void {
    $s = new Sender();
    $code = 'require $argv[1];
        $store = new class implements AuthZero\Store {
            public function get(string $key): ?string { return null; }
            public function set(string $key, string $value, int $seconds): void {}
            public function add(string $key, int $seconds): bool { echo "added {$key}\n"; return true; }
            public function remove(string $key): void { echo "removed {$key}\n"; }
        };
        $w = new AuthZero\Webhooks(keys: [$argv[2]], store: $store, now: static fn (): int => (int) $argv[3]);
        $w->handle("POST", json_decode($argv[4], true), $argv[5], static fn () => $argv[6] === "exit" ? exit : null);';
    foreach (['exit' => ['added', 'removed'], 'return' => ['added']] as $how => $want) {
        $run = [PHP_BINARY, '-r', $code, '--', __DIR__ . '/../autoload.php', $s->public, (string) START, json_encode($s->delivery('e1', START)), DELIVERED, $how];
        exec(implode(' ', array_map(escapeshellarg(...), $run)), $lines, $status);
        same([$want, 0], [array_map(static fn (string $l): string => strtok($l, ' '), $lines), $status], $how);
        $lines = [];
    }
});

Tests::test('the memory store forgets', static function (): void {
    $now = 0;
    $s = new MemoryStore(static function () use (&$now): int {
        return $now;
    });
    same([true, false, true], [$s->add('a', 60), $s->add('a', 60), $s->add('b', 60)]);
    $s->remove('a');
    same(true, $s->add('a', 60));
    $s->set('v', 'x', 60);
    same('x', $s->get('v'));
    $now = 60;
    same([true, null], [$s->add('a', 60), $s->get('v')]);
    for ($i = 0; $i < 10_001; $i++) {
        $s->set("v{$i}", 'x', 60);
        $s->add("s{$i}", 60);
    }
    same([null, 'x', false], [$s->get('v0'), $s->get('v10000'), $s->add('s0', 60)]);
});
