// Loaded before the app only in the instrumented build. A validation worker
// is terminated as soon as it replies, so send its counters with that reply.
import istanbul from 'istanbul-lib-coverage';

if (typeof globalThis.document === 'undefined') {
    const send = globalThis.postMessage.bind(globalThis);
    globalThis.postMessage = (data) => send({ ...data, workerCoverage: globalThis.__coverage__ });
} else {
    const counters = istanbul.createCoverageMap();
    globalThis.Worker = class extends globalThis.Worker {
        constructor(...args) {
            super(...args);
            this.addEventListener('message', ({ data }) => {
                if (!data.workerCoverage) throw new Error('Missing coverage in worker reply.');
                counters.merge(data.workerCoverage);
                delete data.workerCoverage;
            });
        }
    };
    globalThis.collectCoverage = () => {
        counters.merge(globalThis.__coverage__);
        return JSON.stringify(counters);
    };
}
