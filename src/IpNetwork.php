<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Internal\IpBinary;
use InvalidArgumentException;
use JsonSerializable;
use Stringable;

/**
 * Immutable, canonical CIDR network. Host bits are cleared on construction.
 *
 * IPv4 and IPv6 are distinct address families, including IPv4-mapped IPv6.
 */
final readonly class IpNetwork implements Stringable, JsonSerializable
{
    public IpVersion $version;

    private function __construct(
        public IpAddress $networkAddress,
        public int $prefixLength,
        private string $mask,
    ) {
        $this->version = $networkAddress->version;
    }

    /**
     * A bare address denotes a single-host network (/32 or /128).
     * No surrounding whitespace, zone identifiers or noncanonical prefixes.
     *
     * @throws InvalidArgumentException
     */
    public static function fromString(string $cidr): self
    {
        $prefix = 0;
        $packed = IpBinary::parseCidr($cidr, $prefix);
        if ($packed === null) {
            throw new InvalidArgumentException('Invalid IP network.');
        }

        return self::fromPacked($packed, $prefix);
    }

    public static function tryFromString(string $cidr): ?self
    {
        $prefix = 0;
        $packed = IpBinary::parseCidr($cidr, $prefix);
        return $packed === null ? null : self::fromPacked($packed, $prefix);
    }

    public static function isValid(string $cidr): bool
    {
        $prefix = 0;
        return IpBinary::parseCidr($cidr, $prefix) !== null;
    }

    /** @throws InvalidArgumentException If the prefix is outside the address family's range. */
    public static function fromAddress(IpAddress $address, int $prefixLength): self
    {
        $packed = $address->toBinary();
        if ($prefixLength < 0 || $prefixLength > strlen($packed) * 8) {
            throw new InvalidArgumentException('Prefix length is outside the address family range.');
        }

        return self::fromPacked($packed, $prefixLength);
    }

    /** Returns false for invalid strings or a different address family. */
    public function contains(IpAddress|string $address): bool
    {
        $packed = $address instanceof IpAddress ? $address->toBinary() : IpBinary::pack($address);
        // The network's canonical address and full mask were prepared once.
        // Check the family before bitwise operations (PHP truncates '&' to the
        // shorter string), then compare in constant bounded work.
        return $packed !== null
            && strlen($packed) === strlen($this->mask)
            && ($packed & $this->mask) === $this->networkAddress->toBinary();
    }

    /** Whether every address in the other network belongs to this network. */
    public function containsNetwork(self $other): bool
    {
        return $this->prefixLength <= $other->prefixLength
            && $this->contains($other->networkAddress);
    }

    /** Whether the networks share at least one address. */
    public function overlaps(self $other): bool
    {
        return $this->prefixLength <= $other->prefixLength
            ? $this->contains($other->networkAddress)
            : $other->contains($this->networkAddress);
    }

    /** The inclusive upper endpoint; does not imply an IPv6 broadcast address. */
    public function lastAddress(): IpAddress
    {
        return IpAddress::fromBinary($this->networkAddress->toBinary() | ~$this->mask);
    }

    /** Contiguous network mask, represented in the same address family. */
    public function netmask(): IpAddress
    {
        return IpAddress::fromBinary($this->mask);
    }

    /** Exact number of addresses, including both endpoints; not usable host count. */
    public function addressCount(): string
    {
        $hostBits = strlen($this->mask) * 8 - $this->prefixLength;

        // 2^128 requires 17 bytes, one more than the largest IPv6 address.
        $leadingByte = pack('C', 1 << ($hostBits % 8));
        return IpBinary::toDecimal($leadingByte . str_repeat("\0", intdiv($hostBits, 8)));
    }

    public function equals(self $other): bool
    {
        return $this->prefixLength === $other->prefixLength
            && $this->networkAddress->equals($other->networkAddress);
    }

    public function __toString(): string
    {
        return $this->networkAddress->value . '/' . $this->prefixLength;
    }

    public function jsonSerialize(): string
    {
        return (string) $this;
    }

    /** @return array{cidr: string} */
    public function __serialize(): array
    {
        return ['cidr' => (string) $this];
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        if (count($data) !== 1 || !is_string($data['cidr'] ?? null)) {
            throw new InvalidArgumentException('Invalid serialized IP network.');
        }

        $network = self::fromString($data['cidr']);
        $this->networkAddress = $network->networkAddress;
        $this->prefixLength = $network->prefixLength;
        $this->mask = $network->mask;
        $this->version = $network->version;
    }

    private static function fromPacked(string $packed, int $prefix): self
    {
        $mask = IpBinary::mask(strlen($packed), $prefix);
        return new self(IpAddress::fromBinary($packed & $mask), $prefix, $mask);
    }
}
