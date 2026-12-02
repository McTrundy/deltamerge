"""Command-line interface for DeltaMerge."""

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import __version__
from .repository import Repository
from . import snapshots


def options(parser, local=False):
    default = argparse.SUPPRESS if local else None
    parser.add_argument('-r', '--repo', type=Path, default=default, help='repository directory')
    parser.add_argument('--password-file', type=Path, default=default, help='read the repository password from a file')
    parser.add_argument('--set', dest='group', default=argparse.SUPPRESS if local else 'default', help='backup set')


def parser():
    command = argparse.ArgumentParser(description='Encrypted incremental file backups.')
    command.add_argument('--version', action='version', version=f'DeltaMerge {__version__}')
    options(command)
    actions = command.add_subparsers(dest='action', required=True)

    def action(name, description):
        sub = actions.add_parser(name, help=description)
        options(sub, local=True)
        return sub

    action('init', 'initialize a repository')
    backup = action('backup', 'capture a directory')
    backup.add_argument('source', type=Path)
    backup.add_argument('--exclude', action='append', default=[], metavar='PATTERN')
    backup.add_argument('--tag', action='append', default=[])
    backup.add_argument('--read-all', action='store_true', help='read file contents even when their metadata matches')
    listing = action('snapshots', 'list snapshots in a backup set')
    listing.add_argument('--json', action='store_true')
    restore = action('restore', 'restore a snapshot into a new or empty directory')
    restore.add_argument('snapshot')
    restore.add_argument('--target', type=Path, required=True)
    check = action('check', 'verify repository data by reconstructing snapshots')
    check.add_argument('snapshot', nargs='?')
    hold = action('hold', 'protect a snapshot from retention')
    hold.add_argument('snapshot')
    hold.add_argument('--release', action='store_true')
    forget = action('forget', 'expire snapshots and merge the surviving chain')
    forget.add_argument('snapshots', nargs='*')
    forget.add_argument('--keep-last', type=int)
    forget.add_argument('--dry-run', action='store_true')
    forget.add_argument('--prune', action='store_true')
    prune = action('prune', 'remove unreferenced objects')
    prune.add_argument('--dry-run', action='store_true')
    return command


def password(args):
    file = args.password_file or os.environ.get('DELTAMERGE_PASSWORD_FILE')
    if file:
        secret = Path(file).read_bytes().rstrip(b'\r\n')
    elif 'DELTAMERGE_PASSWORD' in os.environ:
        secret = os.environ['DELTAMERGE_PASSWORD'].encode()
    else:
        if not sys.stdin.isatty():
            raise ValueError('supply --password-file or DELTAMERGE_PASSWORD')
        secret = getpass.getpass('Repository password: ').encode()
        if args.action == 'init' and getpass.getpass('Confirm password: ').encode() != secret:
            raise ValueError('passwords differ')
    if not secret:
        raise ValueError('repository password is empty')
    return secret


def print_snapshots(points, as_json):
    entries = [{key: point[key] for key in ('id', 'time', 'tags', 'held', 'source')} for point in points]
    if as_json:
        print(json.dumps(entries, indent=2))
        return
    for point in entries:
        tags = ','.join(point['tags'])
        held = ' [held]' if point['held'] else ''
        print(f"{point['id']}  {point['time']}  {point['source']}{held}" + (f'  {tags}' if tags else ''))


def prune(repo, catalog, dry_run):
    count, size = repo.prune(catalog, dry_run)
    print(f'{"Would remove" if dry_run else "Removed"} {count} objects ({size} bytes)')


def run(args):
    root = args.repo or os.environ.get('DELTAMERGE_REPOSITORY')
    if not root:
        raise ValueError('supply --repo or DELTAMERGE_REPOSITORY')
    root = Path(root).expanduser().resolve()
    secret = password(args)
    if args.action == 'init':
        Repository.init(root, secret)
        print(f'Initialized {root}')
        return
    write = args.action in ('backup', 'hold', 'forget', 'prune') and not getattr(args, 'dry_run', False)
    with Repository.open(root, secret, write=write) as repo:
        catalog = repo.catalog()
        if args.action == 'backup':
            identity = snapshots.backup(repo, catalog, args.group, args.source.expanduser().resolve(), args.exclude,
                                        args.tag, args.read_all)
            print(identity)
        elif args.action == 'prune':
            prune(repo, catalog, args.dry_run)
        elif args.action == 'snapshots':
            print_snapshots(catalog['sets'].get(args.group, {}).get('snapshots', []), args.json)
        else:
            points = snapshots.group_points(catalog, args.group)
            if args.action == 'restore':
                index = snapshots.select(points, args.snapshot)
                target = args.target.expanduser().absolute()
                if target.is_symlink():
                    raise ValueError('restore destination must be a directory path')
                target = target.resolve()
                if target.is_relative_to(root):
                    raise ValueError('restore destination is inside the repository')
                snapshots.restore(repo, points[:index + 1], target)
                print(f"Restored {points[index]['id']} to {target}")
            elif args.action == 'check':
                repo.prune(catalog, dry_run=True)
                selected = [snapshots.select(points, args.snapshot)] if args.snapshot else list(range(len(points)))
                count = sum(snapshots.check(repo, points[:index + 1]) for index in selected)
                print(f'Verified {len(selected)} snapshots and {count} file versions')
            elif args.action == 'hold':
                point = points[snapshots.select(points, args.snapshot)]
                point['held'] = not args.release
                repo.commit(catalog)
                print(f'{"Released" if args.release else "Held"} {point["id"]}')
            elif args.action == 'forget':
                forget(repo, catalog, points, args)


def forget(repo, catalog, points, args):
    targets = {points[snapshots.select(points, selector)]['id'] for selector in args.snapshots}
    if args.keep_last is not None:
        if args.keep_last < 0:
            raise ValueError('--keep-last must be nonnegative')
        oldest = max(0, len(points) - args.keep_last)
        targets.update(point['id'] for point in points[:oldest] if not point['held'])
    elif not targets:
        raise ValueError('specify snapshots to forget or --keep-last')
    targets = [point['id'] for point in points if point['id'] in targets]
    if args.dry_run:
        held = next((point['id'] for point in points if point['held'] and point['id'] in targets), None)
        if held is not None:
            raise ValueError(f'snapshot {held} is held')
        for ident in targets:
            print(f'Would forget {ident}')
        return
    snapshots.forget(repo, points, targets)
    if targets:
        repo.commit(catalog)
        for ident in targets:
            print(f'Forgot {ident}')
    if args.prune:
        prune(repo, catalog, dry_run=False)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        run(args)
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f'deltamerge: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('deltamerge: interrupted', file=sys.stderr)
        return 130
    return 0
