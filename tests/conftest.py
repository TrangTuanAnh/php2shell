import pytest

from php2shell.core.encoder import BestFitEncoder
from php2shell.core.transport import ExploitResponse


@pytest.fixture
def encoder():
    return BestFitEncoder()


@pytest.fixture
def vulnerable_url():
    return "http://localhost:8080/hello.php"


@pytest.fixture
def successful_response():
    return ExploitResponse(
        status_code=200,
        headers={"X-Powered-By": "PHP/8.1.28", "Server": "Apache/2.4.57"},
        body='P2S_' + 'e99a18c428cb38d5f260853678922e03' + '_S2P',
        elapsed_ms=42.0,
        success=True,
        output='P2S_e99a18c428cb38d5f260853678922e03_S2P',
    )


@pytest.fixture
def failed_response():
    return ExploitResponse(
        status_code=403,
        headers={},
        body="Forbidden",
        elapsed_ms=10.0,
        success=False,
        output="Forbidden",
    )
