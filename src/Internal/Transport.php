<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Http\Curl;
use AuthZero\Http\Request;

final readonly class Transport
{
    private \Closure $http;

    public function __construct(?callable $http)
    {
        $this->http = ($http ?? new Curl())(...);
    }

    public function send(string $method, string $address, #[\SensitiveParameter] array $headers = [], #[\SensitiveParameter] ?string $body = null): Reply
    {
        $to = Address::read($address);
        if ($to === null || str_contains($address, '#')) {
            throw new \InvalidArgumentException('the address of a request has to be complete and encoded');
        }
        if (preg_match('/^[A-Z]+$/D', $method) !== 1) {
            throw new \InvalidArgumentException('the method of a request is written in capital letters');
        }
        $headers = ['accept' => 'application/json', 'user-agent' => 'authzero-php', ...$headers];
        foreach ($headers as $value) {
            if (preg_match('/^[ -~]*$/D', $value) !== 1) {
                throw new \RuntimeException('a header has characters that cannot be sent');
            }
        }
        $response = ($this->http)(new Request($method, $address, $headers, $body));
        if (strlen($response->body) > Curl::MAX_ANSWER) {
            throw new \RuntimeException("the answer of {$to->host} is too long");
        }
        return new Reply($response->status, $response->headers, $response->body);
    }
}
