import json
from pathlib import Path
import zipfile

import pandas as pd
import pytest

from anchorgate.breakglass import compare_features, file_checksums, unpack, verify_checksums
from anchorgate.features.sessions import FEATURE_COLUMNS
from anchorgate.winpcap import sanitize_directory


def test_checksums_detect_tampering_missing_and_extra(tmp_path):
    (tmp_path/'record.txt').write_text('recording')
    (tmp_path/'checksums.json').write_text(json.dumps(file_checksums(tmp_path)))
    verify_checksums(tmp_path)
    (tmp_path/'record.txt').write_text('changed')
    with pytest.raises(ValueError,match='record.txt'): verify_checksums(tmp_path)
    (tmp_path/'record.txt').write_text('recording')
    (tmp_path/'extra').write_text('extra')
    with pytest.raises(ValueError,match='extra'): verify_checksums(tmp_path)
    (tmp_path/'extra').unlink(); (tmp_path/'record.txt').unlink()
    with pytest.raises(ValueError,match='record.txt'): verify_checksums(tmp_path)


def test_feature_check_is_order_independent_and_detects_difference():
    one={'session_id':'one',**{name:1.0 for name in FEATURE_COLUMNS}}
    two={'session_id':'two',**{name:2.0 for name in FEATURE_COLUMNS}}
    saved=pd.DataFrame([one,two]); actual=pd.DataFrame([two,one])
    compare_features(saved,actual)
    actual.loc[0,FEATURE_COLUMNS[0]]=20
    with pytest.raises(ValueError,match='features differ'): compare_features(saved,actual)
    with pytest.raises(ValueError,match='duplicate'): compare_features(saved,pd.concat([saved,saved.iloc[:1]]))


def test_unpack_rejects_parent_traversal(tmp_path):
    archive=tmp_path/'bad.zip'
    with zipfile.ZipFile(archive,'w') as z: z.writestr('../outside','unsafe')
    with pytest.raises(ValueError,match='unsafe'): unpack(archive,tmp_path/'out')
    assert not (tmp_path/'outside').exists()


def test_sanitize_closed_raw_removes_only_after_success(tmp_path, make_pcap):
    source=tmp_path/'raw'; output=tmp_path/'sanitized'; source.mkdir()
    make_pcap([],str(source/'closed.pcap'))
    assert sanitize_directory(source,output,include_newest=True)==1
    assert not (source/'closed.pcap').exists() and (output/'closed.pcap').exists()
    (source/'broken.pcap').write_bytes(b'not a pcap')
    with pytest.raises(ValueError): sanitize_directory(source,output,include_newest=True)
    assert (source/'broken.pcap').exists()


def test_crash_recovery_stops_only_owned_children_then_sanitizes(monkeypatch, tmp_path):
    import anchorgate.raw_recovery as recovery
    events=[]
    class Child:
        def children(self,recursive): return []
        def terminate(self): events.append('terminate')
    child=Child()
    monkeypatch.setattr(recovery,'same_process',lambda pid,started: child if pid==7 else None)
    monkeypatch.setattr(recovery.psutil,'wait_procs',lambda children,timeout: (children,[]))
    monkeypatch.setattr(recovery.psutil,'process_iter',lambda attrs: [])
    monkeypatch.setattr(recovery,'sanitize_directory',lambda raw,out,include_newest: events.append('sanitize') or 1)
    assert recovery.recover({'children':[{'pid':7,'started':1}], 'raw':str(tmp_path/'raw'),'out':str(tmp_path/'out')})==1
    assert events==['terminate','sanitize']
    class Other:
        info={'name':'dumpcap.exe'}
    monkeypatch.setattr(recovery.psutil,'process_iter',lambda attrs: [Other()])
    with pytest.raises(RuntimeError,match='another dumpcap'): recovery.recover({'children':[],'raw':'x','out':'y'})


def test_watch_recovers_when_supervisor_disappears(monkeypatch, tmp_path, capsys):
    import anchorgate.raw_recovery as recovery
    state={'parent':{'pid':1,'started':1},'children':[],'raw':'x','out':'y','done':str(tmp_path/'done')}
    path=tmp_path/'state.json'; path.write_text(json.dumps(state),encoding='utf8')
    monkeypatch.setattr(recovery,'same_process',lambda pid,started: None)
    monkeypatch.setattr(recovery,'recover',lambda data: 2)
    recovery.watch(path)
    assert '[raw-recovery] sanitized=2' in capsys.readouterr().out
