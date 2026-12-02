from jwt.utils import (
    force_bytes, force_unicode, from_base64url_uint, is_pem_format,
    to_base64url_uint
)

import pytest

from .utils import key_path


@pytest.mark.parametrize("inputval,expected", [
    (0, b'AA'),
    (1, b'AQ'),
    (255, b'_w'),
    (65537, b'AQAB'),
    (123456789, b'B1vNFQ'),
    pytest.param(-1, '', marks=pytest.mark.xfail(raises=ValueError))
])
def test_to_base64url_uint(inputval, expected):
    actual = to_base64url_uint(inputval)
    assert actual == expected


@pytest.mark.parametrize("inputval,expected", [
    (b'AA', 0),
    (b'AQ', 1),
    (b'_w', 255),
    (b'AQAB', 65537),
    (b'B1vNFQ', 123456789, ),
])
def test_from_base64url_uint(inputval, expected):
    actual = from_base64url_uint(inputval)
    assert actual == expected


def test_force_unicode_raises_error_on_invalid_object():
    with pytest.raises(TypeError):
        force_unicode({})


def test_force_bytes_raises_error_on_invalid_object():
    with pytest.raises(TypeError):
        force_bytes({})


@pytest.mark.parametrize('label', [
    b'CERTIFICATE',
    b'TRUSTED CERTIFICATE',
    b'PRIVATE KEY',
    b'PUBLIC KEY',
    b'ENCRYPTED PRIVATE KEY',
    b'OPENSSH PRIVATE KEY',
    b'DSA PRIVATE KEY',
    b'RSA PRIVATE KEY',
    b'RSA PUBLIC KEY',
    b'EC PRIVATE KEY',
    b'DH PARAMETERS',
    b'NEW CERTIFICATE REQUEST',
    b'CERTIFICATE REQUEST',
    b'SSH2 PUBLIC KEY',
    b'SSH2 ENCRYPTED PRIVATE KEY',
    b'X509 CRL',
])
@pytest.mark.parametrize('begin,end', [
    (b'-----BEGIN ', b'-----'),
    (b'---- BEGIN ', b' ----'),
])
def test_is_pem_format_detects_pem_types(label, begin, end):
    key = (
        begin + label + end + b'\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n' +
        begin.replace(b'BEGIN', b'END') + label + end + b'\n'
    )

    assert is_pem_format(key)


@pytest.mark.parametrize('mutation', [
    lambda key: key.replace(b'-----END', b'\t-----END'),
    lambda key: key.replace(b'\n', b'\r'),
    lambda key: key.replace(b'\n', b''),
])
def test_is_pem_format_detects_loader_accepted_pem_mutations(mutation):
    with open(key_path('testkey2_rsa.pub.pem'), 'rb') as keyfile:
        key = mutation(keyfile.read())

    assert is_pem_format(key)


@pytest.mark.parametrize('key', [
    b'-----BEGIN PUBLIC KEY-----' * 10000,
    b'-----BEGIN CERTIFICATE-----\n' * 10000,
    b'-----END PUBLIC KEY-----\n-----BEGIN PUBLIC KEY-----\n',
    b'-----BEGIN PUBLIC KEY-----\nMIIB\n-----END CERTIFICATE-----\n',
])
def test_is_pem_format_ignores_incomplete_pem_markers(key):
    assert not is_pem_format(key)


def test_is_pem_format_detects_a_later_pem_block():
    with open(key_path('testkey2_rsa.pub.pem'), 'rb') as keyfile:
        key = b'-----BEGIN PUBLIC KEY-----' + keyfile.read()

    assert is_pem_format(key)


def test_is_pem_format_detects_a_pem_block_after_an_overlapping_end_marker():
    with open(key_path('testkey2_rsa.pub.pem'), 'rb') as keyfile:
        key = b'-----END CERTIFICATE' + keyfile.read()

    assert is_pem_format(key)
