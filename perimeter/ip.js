import { integer, invalid, pattern } from '../service/contracts.js';

export function ipv4(value) {
  pattern(value, /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/, 'IPv4 address');
  const octets = value.split('.').map((part) => integer(Number(part), 0, 255, 'address octet'));
  return octets.reduce((address, part) => address * 256 + part, 0);
}

export function formatIpv4(value) {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.');
}

const privateRanges = [
  [ipv4('10.0.0.0'), ipv4('10.255.255.255')],
  [ipv4('172.16.0.0'), ipv4('172.31.255.255')],
  [ipv4('192.168.0.0'), ipv4('192.168.255.255')],
];

export function privateRange(first, last) {
  if (!privateRanges.some(([lower, upper]) => first >= lower && last <= upper)) {
    invalid('addresses must belong to one private IPv4 range');
  }
}

export function network(value) {
  pattern(value, /^[0-9.]+\/(?:2[4-9]|30)$/, 'location CIDR');
  const [ip, mask] = value.split('/');
  const first = ipv4(ip);
  const width = 2 ** (32 - Number(mask));
  if (first % width !== 0) invalid('location CIDR must identify the network address');
  const last = first + width - 1;
  privateRange(first, last);
  return { cidr: value, first, last, hosts: width - 2 };
}

export function addressAt(subnet, slot) {
  integer(slot, 1, subnet.hosts, 'address slot');
  return formatIpv4(subnet.first + slot);
}

export function slotAt(subnet, address) {
  const slot = ipv4(address) - subnet.first;
  integer(slot, 1, subnet.hosts, 'address slot');
  return slot;
}

export function includes(subnet, address) {
  const ip = ipv4(address);
  return ip >= subnet.first && ip <= subnet.last;
}
