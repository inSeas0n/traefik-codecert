import TraefikCodeCert.Spec.BoundsSandbox

namespace TraefikCodeCert.BugInjection.Historical.T10

open TraefikCodeCert.Spec.BoundsSandbox

def witnessT10Brotli : BrotliOpts := buggyBrotliOpts_T10a
def witnessT10Zstd : ZstdOpts := buggyZstdOpts_T10b

end TraefikCodeCert.BugInjection.Historical.T10
