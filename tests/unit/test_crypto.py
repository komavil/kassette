from kassette import crypto


def test_chap_secret_length():
    s = crypto.chap_secret()
    assert len(s) == 16
