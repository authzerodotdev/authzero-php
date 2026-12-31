<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Store;

final readonly class Issuer
{
    private const FRESH = 3600;

    public Address $address;
    public Transport $transport;
    public \Closure $now;
    private Keep $kept;

    public function __construct(public string $name, public Store $store, ?callable $http, callable $now)
    {
        $this->address = Address::parse('the issuer', $name);
        if (!$this->address->plain || str_ends_with($name, '/')) {
            throw new \InvalidArgumentException('the issuer is the address of the application without a slash at the end');
        }
        $this->transport = new Transport($http);
        $this->now = $now(...);
        $this->kept = Keep::open($store, 'metadata');
    }

    public function now(): int|float
    {
        return ($this->now)();
    }

    public function endpoint(string $member): string
    {
        $address = Address::parse("{$member} of the issuer", $this->metadata()[$member] ?? null);
        if ($address->scheme !== 'https' && $this->address->scheme === 'https') {
            throw new \RuntimeException("{$member} of the issuer has to be an https address");
        }
        return $address->text;
    }

    private function metadata(): array
    {
        $now = $this->now();
        $kept = $this->kept->get($this->name);
        if (is_array($kept['metadata'] ?? null) && ($kept['metadata']['issuer'] ?? null) === $this->name && $now < ($kept['until'] ?? 0)) {
            return $kept['metadata'];
        }
        $reply = $this->transport->send('GET', "{$this->address->origin}/.well-known/oauth-authorization-server{$this->address->path}");
        if ($reply->status === 404) {
            $reply = $this->transport->send('GET', "{$this->name}/.well-known/openid-configuration");
        }
        $metadata = $reply->object();
        if ($reply->status !== 200 || $metadata === null) {
            throw new \RuntimeException("{$this->name} answered {$reply->status} and no metadata");
        }
        if (($metadata['issuer'] ?? null) !== $this->name) {
            throw new \RuntimeException("the metadata at {$this->name} belongs to another issuer");
        }
        $needed = array_intersect_key($metadata, array_flip(['issuer', 'jwks_uri', 'token_endpoint', 'introspection_endpoint']));
        $this->kept->set($this->name, ['metadata' => $needed, 'until' => $now + self::FRESH], self::FRESH);
        return $needed;
    }
}
