<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Internal;

use function preg_match;
use function str_contains;
use function substr;

/** @internal Operations on network-byte-order addresses and prefixes. */
final class IpBinary
{
    private function __construct() {}

    public static function pack(string $address): ?string
    {
        // inet_pton throws ValueError for embedded NUL bytes.
        // The longest valid IPv6 text with an embedded IPv4 address is 45 bytes.
        if (strlen($address) > 45 || str_contains($address, "\0")) {
            return null;
        }

        $packed = inet_pton($address);
        return $packed === false ? null : $packed;
    }

    /**
     * Parse CIDR or a bare host address, without trimming or coercing input.
     * The prefix is written only after successful validation.
     */
    public static function parseCidr(string $cidr, int &$prefix): ?string
    {
        // Bound parsing work before splitting untrusted input.
        if (strlen($cidr) > 49) {
            return null;
        }

        $slash = strpos($cidr, '/');
        if ($slash === false) {
            $packed = self::pack($cidr);
            if ($packed !== null) {
                $prefix = strlen($packed) * 8;
            }
            return $packed;
        }

        $rawPrefix = substr($cidr, $slash + 1);
        if (preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/', $rawPrefix) !== 1) {
            return null;
        }

        $packed = self::pack(substr($cidr, 0, $slash));
        if ($packed === null) {
            return null;
        }

        $bits = (int) $rawPrefix;
        if ($bits > strlen($packed) * 8) {
            return null;
        }

        $prefix = $bits;
        return $packed;
    }

    /** The prefix must already be validated for the supplied byte length. */
    public static function mask(int $byteLength, int $prefix): string
    {
        $mask = str_repeat("\xff", intdiv($prefix, 8));
        if (($remainder = $prefix % 8) !== 0) {
            $mask .= chr((0xff << (8 - $remainder)) & 0xff);
        }

        return str_pad($mask, $byteLength, "\0");
    }

    /** The prefix must already be validated for the network's byte length. */
    public static function matches(string $address, string $network, int $prefix): bool
    {
        if (strlen($address) !== strlen($network)) {
            return false;
        }

        $fullBytes = intdiv($prefix, 8);
        $remainder = $prefix % 8;
        if ($fullBytes > 0 && strncmp($address, $network, $fullBytes) !== 0) {
            return false;
        }
        if ($remainder === 0) {
            return true;
        }

        $mask = 0xff << (8 - $remainder);
        return (ord($address[$fullBytes]) & $mask) === (ord($network[$fullBytes]) & $mask);
    }

    /** Convert a big-endian unsigned byte string to an exact decimal string. */
    public static function toDecimal(string $packed): string
    {
        // Little-endian base-10^6 limbs. Each multiplication fits 32-bit PHP.
        $limbs = [0];
        $base = 1_000_000;
        for ($i = 0, $length = strlen($packed); $i < $length; ++$i) {
            $carry = ord($packed[$i]);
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
}
