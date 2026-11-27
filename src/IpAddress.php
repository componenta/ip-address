<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use InvalidArgumentException;
use JsonSerializable;
use Stringable;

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

    private function __construct(
        public string $value,
        string $packed,
    ) {
        $this->packed = $packed;
        $this->version = str_contains($value, ':') ? IpVersion::V6 : IpVersion::V4;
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

        $packed = self::pack($ip);

        if ($packed === null) {
            throw new InvalidArgumentException("Invalid IP address: {$ip}");
        }

        return new self(inet_ntop($packed), $packed);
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
        return self::pack(trim($ip, ' ')) !== null;
    }

    public static function isValidV4(string $ip): bool
    {
        $packed = self::pack(trim($ip, ' '));
        return $packed !== null && strlen($packed) === 4;
    }

    public static function isValidV6(string $ip): bool
    {
        $packed = self::pack(trim($ip, ' '));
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
    public function isInRange(string $cidr): bool
    {
        [$range, $prefixRaw] = explode('/', $cidr, 2) + [1 => null];

        $rangePacked = self::pack($range);
        if ($rangePacked === null || strlen($rangePacked) !== strlen($this->packed)) {
            return false;
        }

        if ($prefixRaw === null) {
            return $this->packed === $rangePacked;
        }

        if (preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/', $prefixRaw) !== 1) {
            return false;
        }
        $prefix = (int) $prefixRaw;
        if ($prefix > strlen($this->packed) * 8) {
            return false;
        }

        $fullBytes = intdiv($prefix, 8);
        $remainder = $prefix % 8;
        if ($fullBytes > 0 && strncmp($this->packed, $rangePacked, $fullBytes) !== 0) {
            return false;
        }
        if ($remainder === 0) {
            return true;
        }

        $mask = 0xFF << (8 - $remainder);
        return (ord($this->packed[$fullBytes]) & $mask) === (ord($rangePacked[$fullBytes]) & $mask);
    }

    /**
     * @param string[] $cidrs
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
        // Little-endian base-10^6 limbs. A limb multiplied by 256 plus
        // carry is at most 255,999,999, including on 32-bit PHP.
        $limbs = [0];
        $base = 1_000_000;
        for ($i = 0, $length = strlen($this->packed); $i < $length; ++$i) {
            $carry = ord($this->packed[$i]);
            foreach ($limbs as $j => $limb) {
                $value = $limb * 256 + $carry;
                $limbs[$j] = $value % $base;
                $carry = intdiv($value, $base);
            }
            if ($carry !== 0) {
                $limbs[] = $carry;
            }
        }

        $result = (string) array_pop($limbs);
        while ($limbs !== []) {
            $result .= str_pad((string) array_pop($limbs), 6, '0', STR_PAD_LEFT);
        }

        return $result;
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


    private function mappedV4(): ?self
    {
        if (!$this->isV6()) {
            return null;
        }

        $packed = $this->toBinary();
        if (substr($packed, 0, 12) !== str_repeat("\0", 10) . "\xff\xff") {
            return null;
        }

        return self::fromString(inet_ntop(substr($packed, 12)));
    }

    private static function pack(string $ip): ?string
    {
        // inet_pton throws ValueError for embedded NUL bytes.
        if (str_contains($ip, "\0")) {
            return null;
        }

        $packed = inet_pton($ip);
        return $packed === false ? null : $packed;
    }
}
