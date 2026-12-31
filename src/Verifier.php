<?php

declare(strict_types=1);

namespace AuthZero;

use AuthZero\Http\Headers;
use AuthZero\Internal\Address;
use AuthZero\Internal\Claims;
use AuthZero\Internal\Credential;
use AuthZero\Internal\Encoding;
use AuthZero\Internal\Issuer;
use AuthZero\Internal\Jwt;
use AuthZero\Internal\Keep;
use AuthZero\Internal\KeySet;
use AuthZero\Internal\PublicKey;

final class Verifier
{
    private const ANSWER_KEPT = 10;
    private const PROOF_MAX_AGE = 60;
    private const PROOF_MAX_ID = 200;
    private const PRIVATE_MEMBERS = ['d', 'k', 'p', 'q', 'dp', 'dq', 'qi', 'oth'];

    public readonly string $metadataPath;
    private readonly Issuer $issuer;
    private readonly Address $address;
    private readonly KeySet $keys;
    private readonly Claims $claims;
    private readonly ?Credential $credential;
    private readonly ?Keep $answers;
    private ?Store $proofs;

    /**
     * @param list<string> $scopes
     * @param list<Algorithm> $algorithms
     * @param string|array<string, mixed>|null $privateKey
     * @param (callable(Http\Request): Http\Response)|null $http
     * @param (callable(): (int|float))|null $now
     */
    public function __construct(
        string $issuer,
        public readonly string $audience,
        private readonly array $scopes = [],
        private readonly array $algorithms = [Algorithm::ES256, Algorithm::RS256],
        private readonly bool $requireDPoP = false,
        string $clientId = '',
        #[\SensitiveParameter] ?string $clientSecret = null,
        #[\SensitiveParameter] string|array|null $privateKey = null,
        ?Store $store = null,
        ?callable $http = null,
        ?callable $now = null,
    ) {
        $now ??= static fn (): float => microtime(true);
        $this->issuer = new Issuer($issuer, $store ?? new MemoryStore($now), $http, $now);
        $this->address = Address::parse('the audience', $audience);
        $this->claims = new Claims($issuer, $audience);
        $this->credential = Credential::read($clientId, $clientSecret, $privateKey);
        $this->answers = $this->credential?->keep($this->issuer, 'answer');
        $this->keys = new KeySet($this->issuer->store, $this->issuer->transport, $this->issuer->now, "issuer {$issuer}", fn (): string => $this->issuer->endpoint('jwks_uri'));
        $this->proofs = $store;
        $this->metadataPath = '/.well-known/oauth-protected-resource' . preg_replace('~/$~D', '', $this->address->path);
        foreach ($algorithms as $a) {
            if (!$a instanceof Algorithm || !$a->available()) {
                throw new \InvalidArgumentException('an algorithm is not known to this version of PHP');
            }
        }
        if ($algorithms === []) {
            throw new \InvalidArgumentException('name at least one algorithm');
        }
        if ($requireDPoP) {
            $this->proofs();
        }
    }

    /** @param list<string> $scopes */
    public function verify(#[\SensitiveParameter] string $token, array $scopes = []): Token
    {
        $t = $this->read($token);
        if ($t->keyThumbprint !== '' || $this->requireDPoP) {
            self::unproved('the token needs a proof, so the whole request has to be checked');
        }
        return self::allowed($t, $scopes);
    }

    /**
     * @param array<string, string|list<string>> $headers
     * @param list<string> $scopes
     */
    public function verifyRequest(string $method, string $address, #[\SensitiveParameter] array $headers, array $scopes = []): Token
    {
        $authorization = Headers::one($headers, 'authorization');
        if ($authorization === '') {
            throw new Refusal(RefusalCode::MissingToken, 'there is no token');
        }
        if (preg_match('/^(bearer|dpop) +([^\s,]+)$/iD', $authorization, $sent) !== 1) {
            self::invalid('the Authorization header holds no token');
        }
        $token = $sent[2];
        $t = $this->read($token);
        $bound = $t->keyThumbprint !== '';
        if ($bound !== (strtolower($sent[1]) === 'dpop')) {
            self::invalid('the scheme does not fit the token');
        }
        if ($this->requireDPoP && !$bound) {
            self::invalid('the token is not bound to a key');
        }
        if ($bound) {
            $this->prove(Headers::all($headers, 'dpop'), $method, Address::pathOf($address), $token, $t->keyThumbprint);
        }
        return self::allowed($t, $scopes);
    }

    /**
     * @param list<string> $scopes
     * @param array<string, string|list<string>> $headers
     */
    public function refusal(\Throwable $error, array $scopes = [], #[\SensitiveParameter] array $headers = []): Answer
    {
        $answer = ['content-type' => 'application/json', 'cache-control' => 'no-store'];
        if (!$error instanceof Refusal) {
            return new Answer(503, $answer, '{"error":"temporarily_unavailable"}');
        }
        $code = $error->refusalCode;
        $authorization = Headers::one($headers, 'authorization');
        $bound = $this->requireDPoP || $code === RefusalCode::InvalidProof || preg_match('/^dpop /i', $authorization) === 1;
        $params = [
            $bound ? 'algs="' . implode(' ', self::provedWith()) . '"' : null,
            $code !== RefusalCode::MissingToken ? "error=\"{$code->value}\"" : null,
            $scopes !== [] ? 'scope="' . implode(' ', $scopes) . '"' : null,
            "resource_metadata=\"{$this->address->origin}{$this->metadataPath}\"",
        ];
        $answer['www-authenticate'] = ($bound ? 'DPoP ' : 'Bearer ') . implode(', ', array_filter($params));
        return new Answer($code === RefusalCode::InsufficientScope ? 403 : 401, $answer, Encoding::json(['error' => $code->value]));
    }

    /** @return array<string, mixed> */
    public function metadata(): array
    {
        return array_filter([
            'resource' => $this->audience,
            'authorization_servers' => [$this->issuer->name],
            'scopes_supported' => $this->scopes,
            'bearer_methods_supported' => ['header'],
            'dpop_bound_access_tokens_required' => $this->requireDPoP,
            'dpop_signing_alg_values_supported' => self::provedWith(),
        ]);
    }

    public function serveMetadata(string $method = 'GET'): Answer
    {
        if ($method !== 'GET' && $method !== 'HEAD') {
            return new Answer(405, ['allow' => 'GET, HEAD']);
        }
        $headers = ['content-type' => 'application/json', 'cache-control' => 'max-age=300', 'access-control-allow-origin' => '*'];
        return new Answer(200, $headers, $method === 'HEAD' ? '' : Encoding::json($this->metadata()));
    }

    private function read(#[\SensitiveParameter] string $token): Token
    {
        if (!Jwt::looksSigned($token)) {
            return $this->introspect($token);
        }
        $t = Jwt::parse($token) ?? self::invalid('it is not a signed JWT');
        if (!$t->is('at+jwt')) {
            self::invalid('it is not an access token');
        }
        if (!in_array($t->algorithm(), $this->algorithms, true)) {
            self::invalid('the algorithm is not allowed');
        }
        $kid = $t->header['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            self::invalid('the token names no key');
        }
        $jwk = $this->keys->find(static function (array $keys) use ($kid): ?array {
            foreach ($keys as $k) {
                if (($k['kid'] ?? null) === $kid && ($k['use'] ?? 'sig') === 'sig') {
                    return $k;
                }
            }
            return null;
        }) ?? self::invalid('the key of the token is unknown');
        if (($jwk['alg'] ?? $t->header['alg']) !== $t->header['alg'] || !$t->signedBy(PublicKey::read($jwk))) {
            self::invalid('the signature is not valid');
        }
        return $this->claims->read($t->claims, true, $this->issuer->now());
    }

    private function introspect(#[\SensitiveParameter] string $token): Token
    {
        if ($this->credential === null || $token === '' || strlen($token) > Jwt::MAX_LENGTH) {
            self::invalid('it is not a signed JWT');
        }
        $now = $this->issuer->now();
        $kept = $this->answers->get($token);
        if ($kept !== null && $now < $kept['until']) {
            return $this->introspected($kept['said'], $now);
        }
        $address = $this->issuer->endpoint('introspection_endpoint');
        $said = $this->credential->post($this->issuer, $address, ['token' => $token, 'token_type_hint' => 'access_token'])->object();
        if (!is_bool($said['active'] ?? null)) {
            throw new \RuntimeException('the token could not be introspected');
        }
        $until = $now + self::ANSWER_KEPT;
        if ($said['active']) {
            $until = min($until, $this->introspected($said, $now)->expiresAt->getTimestamp());
        } else {
            $said = ['active' => false];
        }
        $this->answers->set($token, ['said' => $said, 'until' => $until], (int) ceil($until - $now));
        return $this->introspected($said, $now);
    }

    private function introspected(array $said, int|float $now): Token
    {
        return $said['active'] === true ? $this->claims->read($said, false, $now) : self::invalid('it is not active');
    }

    private function prove(#[\SensitiveParameter] array $sent, string $method, string $path, #[\SensitiveParameter] string $token, string $bound): void
    {
        if (count($sent) !== 1 || $sent[0] === '' || str_contains($sent[0], ',')) {
            self::unproved('the request needs exactly one proof');
        }
        $p = Jwt::parse($sent[0]) ?? self::unproved('it is not a signed JWT');
        $jwk = $p->header['jwk'] ?? null;
        if (!$p->is('dpop+jwt') || !is_array($jwk) || array_intersect_key($jwk, array_flip(self::PRIVATE_MEMBERS)) !== []) {
            self::unproved('it is not a proof with a public key');
        }
        $key = PublicKey::read($jwk);
        if ($key === null || !$p->signedBy($key)) {
            self::unproved('the signature is not valid');
        }
        if (!hash_equals($bound, $key->thumbprint)) {
            self::unproved('the token is bound to another key');
        }
        $c = $p->claims;
        $now = $this->issuer->now();
        $at = Claims::seconds($c['iat'] ?? null);
        if (($c['htm'] ?? null) !== $method) {
            self::unproved('the proof is for another method');
        }
        if (Address::read($c['htu'] ?? null)?->target() !== $this->address->origin . ($path === '' ? '/' : $path)) {
            self::unproved('the proof is for another address');
        }
        if ($at === null || abs($now - $at) > self::PROOF_MAX_AGE) {
            self::unproved('the proof is too old or too new');
        }
        if (!is_string($c['ath'] ?? null) || !hash_equals(Encoding::hash($token), $c['ath'])) {
            self::unproved('the proof is for another token');
        }
        $id = $c['jti'] ?? null;
        if (!is_string($id) || $id === '' || strlen($id) > self::PROOF_MAX_ID) {
            self::unproved('the proof has no usable ID');
        }
        if (!$this->proofs()->add('authzero:proof:' . Encoding::hash("{$bound} {$id}"), (int) ceil($at + self::PROOF_MAX_AGE + 1 - $now))) {
            self::unproved('the proof was used before');
        }
    }

    private function proofs(): Store
    {
        return $this->proofs ??= Keep::seen(null, $this->issuer->now);
    }

    /** @return list<string> */
    private static function provedWith(): array
    {
        return array_column(Algorithm::known(), 'value');
    }

    private static function allowed(Token $token, array $scopes): Token
    {
        foreach ($scopes as $scope) {
            if (!$token->has($scope)) {
                throw new Refusal(RefusalCode::InsufficientScope, "the token does not have the scope {$scope}");
            }
        }
        return $token;
    }

    private static function invalid(string $reason): never
    {
        throw new Refusal(RefusalCode::InvalidToken, $reason);
    }

    private static function unproved(string $reason): never
    {
        throw new Refusal(RefusalCode::InvalidProof, $reason);
    }
}
