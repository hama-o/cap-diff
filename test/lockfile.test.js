import test from 'node:test';
import assert from 'node:assert/strict';
import { diffLockfiles } from '../src/lockfile.js';

test('diffLockfiles preserves nested dependency paths and tracks added packages', () => {
  const oldLock = {
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', version: '1.0.0' },
      'node_modules/chalk': { version: '5.3.0' },
      'node_modules/a/node_modules/chalk': { version: '4.1.0' },
      'node_modules/lodash': { version: '4.17.21' },
    },
  };

  const newLock = {
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', version: '1.0.0' },
      'node_modules/chalk': { version: '5.4.0' },
      'node_modules/a/node_modules/chalk': { version: '4.1.2' },
      'node_modules/lodash': { version: '4.17.21' },
      'node_modules/brand-new-pkg': { version: '1.0.0' },
    },
  };

  const { updates, added } = diffLockfiles(oldLock, newLock);
  assert.equal(updates.length, 2);
  assert.equal(updates[0].path, 'node_modules/a/node_modules/chalk');
  assert.equal(updates[0].oldVersion, '4.1.0');
  assert.equal(updates[0].newVersion, '4.1.2');
  assert.equal(updates[1].path, 'node_modules/chalk');
  assert.equal(added.length, 1);
  assert.equal(added[0].spec, 'brand-new-pkg@1.0.0');
});
