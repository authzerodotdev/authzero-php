<?php

declare(strict_types=1);

use AuthZero\Http\Request;
use AuthZero\Http\Response;
use AuthZero\Internal\Transport;

Tests::test('requests with bad parts are not sent', static function (): void {
    $sent = 0;
    $t = new Transport(static function (Request $r) use (&$sent): Response {
        $sent++;
        return new Response(200, [], str_repeat('a', $r->method === 'PUT' ? (4 << 20) + 1 : 1));
    });
    foreach ([['GET', 'https://a.example/ b'], ['GET', "https://a.example/\n"], ['GET', 'https://a.example/#b'], ['GET', 'file:///etc/hosts'], ['get', 'https://a.example']] as [$method, $address]) {
        fails(InvalidArgumentException::class, static fn () => $t->send($method, $address), $address);
    }
    $e = fails(RuntimeException::class, static fn () => $t->send('GET', 'https://a.example', ['authorization' => "Bearer a-secret\r\nx: y"]));
    same([0, false], [$sent, shows($e, 'a-secret')]);
    fails(RuntimeException::class, static fn () => $t->send('PUT', 'https://a.example'), '', 'too long');
});
