<?php

declare(strict_types=1);

namespace AuthZero\Internal;

final readonly class Credential
{
    private const LIFETIME = 60;
    private const ASSERTION = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    private function __construct(
        public string $clientId,
        private \SensitiveParameterValue $secret,
        private ?SigningKey $key,
    ) {
    }

    public static function read(string $clientId, #[\SensitiveParameter] ?string $clientSecret, #[\SensitiveParameter] string|array|null $privateKey): ?self
    {
        $given = array_filter([$clientSecret, $privateKey], static fn (mixed $v): bool => $v !== null && $v !== '' && $v !== []);
        if ($given === []) {
            return null;
        }
        if ($clientId === '') {
            throw new \InvalidArgumentException('a credential needs its clientId');
        }
        if (count($given) === 2) {
            throw new \InvalidArgumentException('give clientSecret or privateKey, not both');
        }
        if (isset($given[0])) {
            return new self($clientId, new \SensitiveParameterValue($clientSecret), null);
        }
        $material = is_array($privateKey) ? Encoding::json($privateKey) : $privateKey;
        return new self($clientId, new \SensitiveParameterValue($material), SigningKey::read($privateKey));
    }

    public function keep(Issuer $issuer, string $prefix): Keep
    {
        return Keep::sealed($issuer->store, $prefix, Encoding::json([$issuer->name, $this->clientId, base64_encode($this->secret->getValue())]));
    }

    public function post(Issuer $issuer, string $address, #[\SensitiveParameter] array $values, #[\SensitiveParameter] array $headers = []): Reply
    {
        $headers['content-type'] = 'application/x-www-form-urlencoded';
        if ($this->key === null) {
            $headers['authorization'] = 'Basic ' . base64_encode(urlencode($this->clientId) . ':' . urlencode($this->secret->getValue()));
        } else {
            $now = (int) floor($issuer->now());
            $values['client_id'] = $this->clientId;
            $values['client_assertion_type'] = self::ASSERTION;
            $values['client_assertion'] = $this->key->sign(['typ' => 'JWT', 'kid' => $this->key->id], [
                'iss' => $this->clientId,
                'sub' => $this->clientId,
                'aud' => $issuer->name,
                'jti' => Encoding::toBase64Url(random_bytes(24)),
                'iat' => $now,
                'exp' => $now + self::LIFETIME,
            ]);
        }
        $reply = $issuer->transport->send('POST', $address, $headers, http_build_query($values, '', '&'));
        if ($reply->status !== 200) {
            throw $reply->problem();
        }
        return $reply;
    }
}
