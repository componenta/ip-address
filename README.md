# Componenta IP Address

IPv4/IPv6 address and CIDR network value objects with validation, normalization, classification, CIDR checks, masking, binary conversion, and JSON/string serialization.

Use it for request metadata, access rules, audit logs, and infrastructure code that should not pass raw IP strings around.

## Installation

```bash
composer require componenta/ip-address
```

## Related Packages

This package validates IP addresses without neighboring Componenta packages.

| Package | Why it may be used nearby |
|---|---|
| `componenta/http-trusted-proxy-middleware` | Trusted proxy middleware can expose client IP values on the request. |
| `componenta/policy` | Authorization policies can use IP/CIDR checks as context. |
| `componenta/validation` | Can validate raw user input before creating `IpAddress`. |

## Usage

```php
use Componenta\Stdlib\IpAddress;

$ip = IpAddress::fromString('192.168.1.10');

(string) $ip;              // "192.168.1.10"
$ip->version->name;        // "V4"
$ip->isPrivate();          // true
$ip->isPublic();           // false
$ip->isInRange('192.168.1.0/24'); // true
$ip->masked();             // "192.168.1.***"
```

## Constructors And Validation

- `fromString()` validates and normalizes or throws `InvalidArgumentException`
- `tryFromString()` returns `null` for invalid input
- `isValid()`, `isValidV4()`, and `isValidV6()` perform static checks

Normalization uses `inet_pton()`/`inet_ntop()`.

## Classification

The object can detect:

- IPv4 vs IPv6
- RFC 1918/private ranges and IPv6 unique local range
- loopback
- link-local
- multicast
- global-unicast classification (not actual network reachability)

`isPublic()` is not the inverse of `isPrivate()`. Reserved, documentation, loopback, multicast, and link-local ranges may be neither public nor private.

## CIDR And Conversion

`isInRange(string|IpNetwork $cidr): bool` returns `false` for invalid CIDR input, invalid prefix, or IP version mismatch. `isInAnyRange(array $cidrs): bool` accepts both CIDR strings and prepared `IpNetwork` objects.

`toBinary()` returns packed binary form. `IpAddress::fromBinary(string $packed): IpAddress` constructs an address from exactly 4 or 16 bytes. `toLong()` returns the exact unsigned decimal string for the complete IPv4 or IPv6 address, without GMP or floating-point arithmetic. Mapped IPv6 addresses retain their full 128-bit numeric value.

## Equality

- `equals()` compares normalized values and does not treat IPv4 and IPv4-mapped IPv6 as equal
- `equalsCanonical()` maps IPv4 to IPv6 first and can compare across versions

IPv4-mapped IPv6 addresses use their embedded IPv4 address for classification and masking; CIDR and strict equality remain version-sensitive. `isPublic()` is not an SSRF protection mechanism: DNS resolution, address selection, redirects and network policy must also be checked.

Global-unicast classification follows the IANA IPv4 and IPv6 special-purpose registries (2025-10-09 snapshot); deprecated or indeterminate special ranges are not global, and native IPv6 is conservatively restricted to 2000::/3 plus explicitly global special assignments. The policy requires review when the registries change. See https://www.iana.org/assignments/iana-ipv4-special-registry and https://www.iana.org/assignments/iana-ipv6-special-registry.

## IP networks

`IpNetwork` is an immutable CIDR value. The constructor factories clear host bits, so `192.0.2.123/24` becomes `192.0.2.0/24`. A bare address means a single-host network. String parsing is strict: whitespace, zone IDs, leading-zero prefixes, signs and out-of-range prefixes are rejected.

Read-only properties:

| Property | Meaning |
|---|---|
| `networkAddress: IpAddress` | Canonical network address (inclusive lower endpoint). |
| `prefixLength: int` | 0–32 for IPv4; 0–128 for IPv6. |
| `version: IpVersion` | Address family. |

| Method | Contract |
|---|---|
| `fromString(string $cidr): IpNetwork` | Parse CIDR or a host address; throws InvalidArgumentException on invalid input. |
| `tryFromString(string $cidr): ?IpNetwork` | Nullable construction. |
| `isValid(string $cidr): bool` | Check the same grammar without constructing an object. |
| `fromAddress(IpAddress $address, int $prefixLength): IpNetwork` | Construct from an address and an explicit valid prefix. |
| `contains(IpAddress\|string $address): bool` | Test address membership; invalid strings and different address families return false. |
| `containsNetwork(IpNetwork $other): bool` | Test whether the entire other network is contained. |
| `overlaps(IpNetwork $other): bool` | Test whether networks share any address. |
| `lastAddress(): IpAddress` | Inclusive upper endpoint; not an IPv6 broadcast address. |
| `netmask(): IpAddress` | Contiguous network mask in the same address family. |
| `addressCount(): string` | Exact total address count, including both endpoints; no enumeration, GMP or floating-point arithmetic. |
| `equals(IpNetwork $other): bool` | Strict equality of canonical network and prefix. |

String and JSON representations use canonical CIDR notation, always including the prefix. PHP serialization restores the same validated representation.

IPv4-mapped IPv6 remains IPv6. Network membership never silently maps addresses across families. Consumers such as trusted-proxy middleware must define their own explicit mapping policy. This object does not determine address reachability, trust, broadcast usability or usable host count. The full IPv6 space (::/0) contains exactly 340282366920938463463374607431768211456 addresses.

Native PHP serialization of `IpAddress` stores the address family, packed bytes and text. Deserialization requires all three fields to agree. The current three-field representation is unchanged.

If you have older records containing only `value` and `version`, export their textual addresses using the version that wrote them before upgrading. Rebuild each address with `IpAddress::fromString()` and verify its family and text before replacing stored records. Two-field records now raise `InvalidArgumentException`.

Invalid address exceptions do not reproduce oversized or non-printable input in their messages. Short printable ASCII diagnostics and the empty-address diagnostic are retained. This is not a guarantee that application exception traces or input logging are redacted.

`IpAddress::mappedV4(): ?IpAddress` extracts the embedded IPv4 value of an IPv4-mapped IPv6 address, or returns `null` for native IPv4 and all other IPv6 addresses. This is explicit conversion; `IpNetwork::contains()` still distinguishes address families.
