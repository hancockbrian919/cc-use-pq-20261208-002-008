import { check, instant, object } from '../format.js';
import { readChannel } from '../dispatch/protocol.js';
import { signDocument } from '../signature.js';

export function attestSyntheticChannel(db, observation, key, now) {
  instant(now, '当前时间');
  object(observation, ['id','route','version','payloadHash','endpoint','port','pin','tls','verified','observedAt','channel'],
    '合成链路观察');
  readChannel(observation);
  check(/^[a-z0-9-]{1,48}\.example\.invalid$/u.test(observation.endpoint),
    'bad_input', '仅支持离线合成对端');
  check(now >= observation.observedAt && now - observation.observedAt <= 30000,
    'stale_channel', '观察时间应在最近三十秒');
  const identity = db.prepare('SELECT witness FROM identity').get();
  check(identity, 'not_initialized', '本地搬运登记尚未安装信任配置');
  return signDocument('channel', observation, key, identity.witness);
}
