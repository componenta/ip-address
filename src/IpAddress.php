<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Internal\IpBinary;
use InvalidArgumentException;
use JsonSerializable;
use Stringable;
use function implode;
use function in_array;
use function preg_match;
use function substr;
use function trim;

final readonly class IpAddress implements Stringable, JsonSerializable
{
    private const array PRIVATE_RANGES = [
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        'fc00::/7',
    ];

    private const array LOOPBACK_RANGES = [
        '127.0.0.0/8',
        '::1/128',
    ];

    private const array LINK_LOCAL_RANGES = [
        '169.254.0.0/16',
        'fe80::/10',
    ];

    private const array MULTICAST_RANGES = [
        '224.0.0.0/4',
        'ff00::/8',
    ];

    public IpVersion $version;
    private string $packed;
    public string $value;

    private function __construct(string $packed)
    {
        $text = inet_ntop($packed);
        if ($text === false) {
            throw new InvalidArgumentException('Invalid packed IP address.');
        }

        $this->packed = $packed;
        $this->value = $text;
        $this->version = strlen($packed) === 4 ? IpVersion::V4 : IpVersion::V6;
    }


    /**
     * @throws InvalidArgumentException If the address is empty or invalid.
     */
    public static function fromString(string $ip): self
    {
        $ip = trim($ip, ' ');

        if ($ip === '') {
            throw new InvalidArgumentException('IP address cannot be empty');
        }

        $packed = IpBinary::pack($ip);

        if ($packed === null) {
            // Preserve the ordinary diagnostic, but never reflect unbounded,
            // binary or control-containing input into an exception message.
            if (strlen($ip) <= 45 && preg_match('/\A[\x20-\x7e]+\z/', $ip) === 1) {
                throw new InvalidArgumentException("Invalid IP address: {$ip}");
            }

            throw new InvalidArgumentException('Invalid IP address.');
        }

        return new self($packed);
    }

    /** @throws InvalidArgumentException If the packed address is not 4 or 16 bytes. */
    public static function fromBinary(string $packed): self
    {
        if (strlen($packed) !== 4 && strlen($packed) !== 16) {
            throw new InvalidArgumentException('Packed IP address must contain 4 or 16 bytes.');
        }

        return new self($packed);
    }

    public static function tryFromString(string $ip): ?self
    {
        try {
            return self::fromString($ip);
        } catch (InvalidArgumentException) {
            return null;
        }
    }


    public static function isValid(string $ip): bool
    {
        return IpBinary::pack(trim($ip, ' ')) !== null;
    }

    public static function isValidV4(string $ip): bool
    {
        $packed = IpBinary::pack(trim($ip, ' '));
        return $packed !== null && strlen($packed) === 4;
    }

    public static function isValidV6(string $ip): bool
    {
        $packed = IpBinary::pack(trim($ip, ' '));
        return $packed !== null && strlen($packed) === 16;
    }


    public function isV4(): bool
    {
        return $this->version === IpVersion::V4;
    }

    public function isV6(): bool
    {
        return $this->version === IpVersion::V6;
    }


    /**
     * Returns true for RFC 1918 private ranges:
     * 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and IPv6 fc00::/7.
     *
     * Note: loopback, link-local, multicast and other reserved ranges are NOT
     * considered private by this method. Use isLoopback(), isLinkLocal(),
     * isMulticast() or isPublic() as needed; !isPublic() does not equal isPrivate().
     */
    public function isPrivate(): bool
    {
        return ($this->mappedV4() ?? $this)->isInAnyRange(self::PRIVATE_RANGES);
    }

    /**
     * Returns true for loopback: 127.0.0.0/8 or ::1
     */
    public function isLoopback(): bool
    {
        return ($this->mappedV4() ?? $this)->isInAnyRange(self::LOOPBACK_RANGES);
    }

    /**
     * Returns true for link-local: 169.254.0.0/16 or fe80::/10
     */
    public function isLinkLocal(): bool
    {
        return ($this->mappedV4() ?? $this)->isInAnyRange(self::LINK_LOCAL_RANGES);
    }

    /**
     * Returns true for multicast: 224.0.0.0/4 or ff00::/8
     */
    public function isMulticast(): bool
    {
        return ($this->mappedV4() ?? $this)->isInAnyRange(self::MULTICAST_RANGES);
    }

    /**
     * Tests global-unicast classification, not actual network reachability.
     * IPv4-mapped IPv6 addresses are classified using their embedded IPv4 address.
     */
    public function isPublic(): bool
    {
        if (($mapped = $this->mappedV4()) !== null) {
            return $mapped->isPublic();
        }

        // IANA special-purpose registries, last updated 2025-10-09.
        // Unknown/deprecated global-reachability entries are treated as false.
        if ($this->isV4()) {
            if (in_array($this->value, ['192.0.0.9', '192.0.0.10'], true)) {
                return true;
            }
            return !$this->isInAnyRange([
                '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
                '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
                '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
                '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
                '224.0.0.0/4', '240.0.0.0/4',
            ]);
        }

        if ($this->isInAnyRange([
            '64:ff9b::/96', '2001:1::1/128', '2001:1::2/128', '2001:1::3/128',
            '2001:3::/32', '2001:4:112::/48', '2001:20::/28', '2001:30::/28',
        ])) {
            return true;
        }

        // Restrict native IPv6 to the currently allocated global unicast block.
        return $this->isInRange('2000::/3')
            && !$this->isInAnyRange(['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20']);
    }


    /**
     * Checks whether the IP falls within a CIDR range.
     * Returns false on version mismatch, invalid range, or invalid prefix.
     *
     * Example: $ip->isInRange('192.168.1.0/24')
     *          $ip->isInRange('2001:db8::/32')
     */
    public function isInRange(string|IpNetwork $cidr): bool
    {
        if ($cidr instanceof IpNetwork) {
            return $cidr->contains($this);
        }

        // An identical canonical host is necessarily valid and needs no parser.
        if ($cidr === $this->value) {
            return true;
        }

        $prefix = 0;
        $packed = IpBinary::parseCidr($cidr, $prefix);
        return $packed !== null && IpBinary::matches($this->packed, $packed, $prefix);
    }

    /**
     * @param array<string|IpNetwork> $cidrs
     */
    public function isInAnyRange(array $cidrs): bool
    {
        foreach ($cidrs as $cidr) {
            if ($this->isInRange($cidr)) {
                return true;
            }
        }

        return false;
    }


    /**
     * Returns an IPv6 representation of this address for canonical comparison.
     * IPv4 is converted to its IPv6-mapped form (::ffff:x.x.x.x).
     * Native IPv6 addresses are returned as-is.
     *
     * Note: use equalsCanonical() if you need cross-version equality.
     */
    public function toMappedV6(): self
    {
        if ($this->isV6()) {
            return $this;
        }

        return self::fromString('::ffff:' . $this->value);
    }

    /**
     * Returns packed binary representation (suitable for storage and sorting).
     * IPv4 -> 4 bytes, IPv6 -> 16 bytes.
     */
    public function toBinary(): string
    {
        return $this->packed;
    }

    /**
     * Returns the unsigned decimal value of the complete address.
     * Works for IPv4 and IPv6 without floating-point arithmetic or GMP.
     */
    public function toLong(): string
    {
        return IpBinary::toDecimal($this->packed);
    }


    /**
     * Masks the IP for logs and UI.
     * IPv4: "192.168.1.100" -> "192.168.1.***"
     * IPv6: "2001:db8::1"   -> "2001:db8::****"
     */
    public function masked(): string
    {
        if (($mapped = $this->mappedV4()) !== null) {
            return '::ffff:' . $mapped->masked();
        }

        if ($this->isV4()) {
            $parts    = explode('.', $this->value);
            $parts[3] = '***';

            return implode('.', $parts);
        }

        $pos = strrpos($this->value, ':');

        return substr($this->value, 0, $pos + 1) . '****';
    }


    /**
     * Compares addresses by their normalized value.
     * IPv4 and its IPv6-mapped form are NOT considered equal.
     * Use equalsCanonical() for cross-version comparison.
     */
    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }

    /**
     * Compares addresses across versions.
     * "127.0.0.1" and "::ffff:127.0.0.1" are considered equal.
     */
    public function equalsCanonical(self $other): bool
    {
        return $this->toMappedV6()->value === $other->toMappedV6()->value;
    }


    public function jsonSerialize(): string
    {
        return $this->value;
    }

    public function __toString(): string
    {
        return $this->value;
    }


    /**
     * Restore the native representation only when text, family and packed bytes agree.
     *
     * @param array<array-key, mixed> $data
     * @throws InvalidArgumentException
     */
    public function __unserialize(array $data): void
    {
        $packedKey = "\0" . self::class . "\0packed";
        $value = $data['value'] ?? null;
        $version = $data['version'] ?? null;

        if (count($data) !== 3 || !is_string($value) || !$version instanceof IpVersion) {
            throw new InvalidArgumentException('Invalid serialized IP address.');
        }

        // Do not trim serialized values or trust redundant binary data.
        $packed = IpBinary::pack($value);
        if ($packed === null || ($data[$packedKey] ?? null) !== $packed) {
            throw new InvalidArgumentException('Invalid serialized IP address.');
        }

        $address = self::fromBinary($packed);
        if ($address->version !== $version) {
            throw new InvalidArgumentException('Invalid serialized IP address.');
        }

        $this->value = $address->value;
        $this->version = $address->version;
        $this->packed = $packed;
    }


    /**
     * Return the embedded IPv4 address of an IPv4-mapped IPv6 address.
     * Return null for native IPv4 or non-mapped IPv6; the address is not modified.
     */
    public function mappedV4(): ?self
    {
        if (!$this->isV6()) {
            return null;
        }

        $packed = $this->toBinary();
        if (substr($packed, 0, 12) !== str_repeat("\0", 10) . "\xff\xff") {
            return null;
        }

        return self::fromBinary(substr($packed, 12));
    }
}
