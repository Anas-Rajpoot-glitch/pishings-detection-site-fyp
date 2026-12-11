import asyncio

from app import service
from app.network import public_url
from ml.url_intelligence import decision, lookup, url_risk


EXAMPLE = "https://smilesvoegol.servebbs.org/voegol.php"


def test_exact_source_scope():
    assert lookup(public_url(EXAMPLE))[0]
    assert lookup(public_url(EXAMPLE.replace("https:", "http:") + "#fragment"))[0]
    assert not lookup(public_url(EXAMPLE.replace("voegol.php", "DifferentPage.php")))[0]
    assert not lookup(public_url(EXAMPLE+"?different=document"))[0]


def test_known_link_does_not_fetch(monkeypatch,tmp_path):
    from app.storage import initialize
    monkeypatch.setenv("LINKSENTRY_STATE",str(tmp_path))
    initialize()
    async def unexpected(_):
        raise AssertionError("Exact match attempted page collection")
    monkeypatch.setattr(service,"evidence",unexpected)
    result,_,_=asyncio.run(service.scan(EXAMPLE))
    assert (result["analysis_mode"],result["verdict"])==("known_url","Phishing")
    assert result["confidence"] is None and result["source"].startswith("Kaggle")


def test_strict_policy():
    low={"verdict":"Legitimate","risk_score":.05}
    uncertain={"verdict":"Legitimate","risk_score":.4966}
    assert decision(False,uncertain,.4)=="Inconclusive"
    assert decision(False,low,.05)=="Inconclusive"
    assert decision(True,low,.05)=="Legitimate"
    assert decision(True,uncertain,.05)=="Inconclusive"
    assert decision(True,low,.45)=="Inconclusive"
    assert decision(False,low,.97)=="Phishing"
    assert decision(True,{"verdict":"Phishing","risk_score":.8},.05)=="Phishing"
    assert 0<=url_risk(EXAMPLE)<=1
