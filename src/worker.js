import buildKey from '../.turingpot/build-key.js';
import { inventory } from './inventory.js';
import { receiver, report } from './report.js';

export default {
  fetch(request, env = {}, ctx) {
    const target = receiver(env);
    return inventory(request, {
      secret: env.TURINGPOT_KEY ?? buildKey,
      sourceIp: request.headers.get('cf-connecting-ip'),
      ja4: request.cf?.botManagement?.ja4,
      log(event) {
        console.log(event);
        if (!target) return;
        const sending = report(event, target);
        // Keep the Worker alive until the report is sent, without delaying the response.
        if (ctx?.waitUntil) ctx.waitUntil(sending);
      },
    });
  },
};
