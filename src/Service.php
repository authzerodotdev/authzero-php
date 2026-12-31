<?php

declare(strict_types=1);

namespace AuthZero;

use AuthZero\Internal\Credential;
use AuthZero\Internal\Encoding;
use AuthZero\Internal\Grant;
use AuthZero\Internal\Issuer;
use AuthZero\Internal\Keep;
use AuthZero\Internal\Reply;
use AuthZero\Internal\SigningKey;

final class Service
{
    private const REFRESH_BEFORE = 60;
    private const LATEST = 2 ** 40;

    private readonly Issuer $issuer;
    private readonly Credential $credential;
    private readonly Keep $kept;
    private readonly string $name;

    /**
     * @param string|array<string, mixed>|null $privateKey
     * @param list<string> $scopes
     * @param (callable(Http\Request): Http\Response)|null $http
     * @param (callable(): (int|float))|null $now
     */
    public function __construct(
        string $issuer,
        string $clientId,
        #[\SensitiveParameter] ?string $clientSecret = null,
        #[\SensitiveParameter] string|array|null $privateKey = null,
        private readonly string $resource = '',
        private readonly array $scopes = [],
        private readonly bool $dpop = false,
        ?Store $store = null,
        ?callable $http = null,
        ?callable $now = null,
    ) {
        $now ??= static fn (): float => microtime(true);
        $this->issuer = new Issuer($issuer, $store ?? new MemoryStore($now), $http, $now);
        $this->credential = Credential::read($clientId, $clientSecret, $privateKey)
            ?? throw new \InvalidArgumentException('a service needs its clientId and a credential');
        $this->kept = $this->credential->keep($this->issuer, 'token');
        $this->name = Encoding::json([$issuer, $clientId, $resource, $scopes, $dpop]);
    }

    public function token(): AccessToken
    {
        return $this->grant()->token;
    }

    /** @return array<string, string> */
    public function headers(string $method, string $address): array
    {
        return $this->headersOf($this->grant(), $method, $address);
    }

    public function call(string $method, string $address, #[\SensitiveParameter] array|object|null $body = null): ?array
    {
        return self::read($this->send($method, $address, $body));
    }

    /** @internal */
    public function send(string $method, string $address, #[\SensitiveParameter] array|object|null $body = null): Reply
    {
        $sent = $body === null ? null : Encoding::json($body === [] ? new \stdClass() : $body);
        $json = $body === null ? [] : ['content-type' => 'application/json'];
        $grant = $this->grant();
        $reply = $this->issuer->transport->send($method, $address, $this->headersOf($grant, $method, $address) + $json, $sent);
        if ($reply->status === 401) {
            $grant = $this->grant($grant->token->value());
            $reply = $this->issuer->transport->send($method, $address, $this->headersOf($grant, $method, $address) + $json, $sent);
        }
        if ($reply->status < 200 || $reply->status > 299) {
            throw $reply->problem();
        }
        return $reply;
    }

    private static function read(Reply $reply): ?array
    {
        $said = $reply->object();
        if ($said === null && $reply->body !== '') {
            throw new \RuntimeException('the answer is not the expected JSON');
        }
        return $said;
    }

    private function headersOf(Grant $grant, string $method, string $address): array
    {
        $token = $grant->token->value();
        $headers = ['authorization' => "{$grant->token->type} {$token}"];
        if ($grant->key !== null) {
            $headers['dpop'] = $grant->key->proof($method, $address, $token, $this->issuer->now());
        }
        return $headers;
    }

    private function grant(#[\SensitiveParameter] ?string $refused = null): Grant
    {
        $kept = Grant::read($this->kept->get($this->name), $this->dpop);
        if ($kept !== null && $kept->token->value() !== $refused && $this->issuer->now() < $kept->until) {
            return $kept;
        }
        $this->kept->remove($this->name);
        $address = $this->issuer->endpoint('token_endpoint');
        $now = $this->issuer->now();
        $key = $this->dpop ? $kept?->key ?? SigningKey::fresh() : null;
        $values = ['grant_type' => 'client_credentials'];
        if ($this->resource !== '') {
            $values['resource'] = $this->resource;
        }
        if ($this->scopes !== []) {
            $values['scope'] = implode(' ', $this->scopes);
        }
        $proof = $key === null ? [] : ['dpop' => $key->proof('POST', $address, null, $now)];
        $said = $this->credential->post($this->issuer, $address, $values, $proof)->object();
        $grant = $this->granted($said, $now, $key) ?? throw new \RuntimeException('the token endpoint answered without a usable token');
        if ($grant->until > $now) {
            $this->kept->set($this->name, $grant->write(), (int) ceil($grant->until - $now));
        }
        return $grant;
    }

    private function granted(#[\SensitiveParameter] ?array $said, int|float $now, ?SigningKey $key): ?Grant
    {
        $type = $key === null ? 'Bearer' : 'DPoP';
        [$value, $given, $lifetime, $scope] = [$said['access_token'] ?? null, $said['token_type'] ?? null, $said['expires_in'] ?? null, $said['scope'] ?? ''];
        if (!is_string($value) || $value === '' || !is_string($given) || strcasecmp($given, $type) !== 0 || !is_string($scope)) {
            return null;
        }
        if (!is_int($lifetime) && !is_float($lifetime) || $lifetime < 0 || $lifetime > self::LATEST) {
            return null;
        }
        $scopes = array_values(array_filter(explode(' ', $scope), static fn (string $s): bool => $s !== ''));
        $token = new AccessToken($value, $type, $scopes, Grant::moment($now + $lifetime));
        return new Grant($token, $now + $lifetime - min(self::REFRESH_BEFORE, $lifetime / 5), $key);
    }
}
