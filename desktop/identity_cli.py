"""AirGap desktop identity setup and public-key pinning CLI."""
import argparse
from getpass import getpass
import sqlite3
from airgap.core import ProtocolError
from airgap.identity_store import IdentityStore, read_bundle, write_bundle, default_state_dir

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', default=None, help='alternate local profile directory (for testing)')
    sub=parser.add_subparsers(dest='command',required=True)
    init=sub.add_parser('init'); init.add_argument('label')
    sub.add_parser('show')
    export=sub.add_parser('export'); export.add_argument('path')
    pin=sub.add_parser('trust'); pin.add_argument('path'); pin.add_argument('--fingerprint',required=True,help='full SHA-256 fingerprint verified with the owner independently')
    sub.add_parser('list')
    remove=sub.add_parser('remove'); remove.add_argument('fingerprint')
    args=parser.parse_args()
    try:
        with IdentityStore(args.state_dir) as store:
            if args.command=='init':
                password=getpass('New passphrase (at least 12 characters): ')
                if password!=getpass('Confirm passphrase: '):
                    raise ProtocolError('passphrases do not match')
                identity=store.create(args.label,password)
                print('Persistent identity created.')
            else:
                identity=store.unlock(getpass('Identity passphrase: '))
            if args.command in ('init','show'):
                print('Label:',identity.label)
                print('Fingerprint:',identity.id)
                print('Local storage:',store.directory)
            elif args.command=='export':
                write_bundle(args.path,identity)
                print('Public bundle exported:',args.path)
                print('Fingerprint:',identity.id)
            elif args.command=='trust':
                peer_id=store.pin(read_bundle(args.path),args.fingerprint,identity)
                print('Peer pinned:',peer_id)
            elif args.command=='list':
                peers=store.peers()
                print('Trusted peers:',len(peers))
                for peer_id,bundle in peers.items():
                    print(bundle['label'],peer_id)
            elif args.command=='remove':
                store.remove(args.fingerprint)
                print('Peer removed from local trust registry.')
    except (ValueError,TypeError,KeyError,OSError,sqlite3.Error) as exc:
        print('ERROR:',exc)
        return 1
    except (KeyboardInterrupt,EOFError):
        print('\nCancelled.')
        return 1
    return 0

if __name__=='__main__':
    raise SystemExit(main())
