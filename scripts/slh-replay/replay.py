from pathlib import Path
from hashlib import sha256
import os
import subprocess
import sys

root = Path(__file__).resolve().parent
SPEC_SHA256 = 'a4d63b72c190a8ddd97289a78771435f5b8ab485c74f4a415c1ff59f6e027b3f'
dry_run_export = None
argv = sys.argv[1:]
if len(argv) >= 2 and argv[0] == '--check-export':
    project = Path(argv[1]).resolve()
    dry_run_export = Path(argv[2]).resolve() if len(argv) >= 3 else None
else:
    project, jar, epoch, cache, work = map(lambda value: Path(value).resolve(), argv)
spec = project / 'src/test/scala/ergo/quantum/StatelessSlhDsaVaultSpec.scala'

def checked(path, *expected):
    data = path.read_bytes()
    if sha256(data).hexdigest() not in expected:
        raise ValueError(path)
    return data

lines = checked(spec, SPEC_SHA256).decode('utf8').splitlines()

def find_index(needle, start=0):
    matches = [idx for idx in range(start, len(lines)) if needle in lines[idx]]
    if not matches:
        raise ValueError(f'Missing anchor in StatelessSlhDsaVaultSpec.scala: {needle}')
    return matches[0]

def extract_between(start_needle, end_needle, start=0):
    i = find_index(start_needle, start)
    j = find_index(end_needle, i)
    return '\n'.join(lines[i:j + 1]) + '\n'

def extract_line(needle, start=0):
    i = find_index(needle, start)
    return lines[i] + '\n'

source = extract_between('package ergo.quantum', 'ContextExtension(Map(0.toByte -> ByteConstant(3.toByte), VerifierVarId -> ByteArrayConstant(ast)))').replace('class StatelessSlhDsaVaultSpec extends AnyFunSuite {', '''object VaultExport {
  private var label = ""
  private def select(name: String, program: Array[Byte]): Unit = {
    label = name
    java.nio.file.Files.write(java.nio.file.Paths.get("wire", name + ".ast"), program)
  }''').replace('      (allOk, sumCost, stx.id)', '''      require(allOk && height == 2000000 && dataInputs.isEmpty)
      val writer = sigma.serialization.SigmaSerializer.startWriter()
      ErgoLikeTransactionSerializer.serialize(stx, writer)
      def writeFile(suffix: String, bytes: Array[Byte]): Unit = {
        java.nio.file.Files.write(java.nio.file.Paths.get("wire", label + suffix), bytes)
      }
      writeFile(".tx", writer.toBytes)
      inputs.zipWithIndex.foreach { case (box, position) => writeFile("." + position + ".box", box.bytes) }
      (allOk, sumCost, stx.id)''')
source = source.replace('      val stx      = utx.toSigned(proofs)', '''      val stx      = utx.toSigned(proofs)
      val hybrid = !label.startsWith("pure")
      val template = SlhIndexModel.compiled()(if (hybrid) 1 else 0)
      val expected = if (hybrid) serializeStandaloneVerifier(compileV6(StatelessSlhDsaHybridScript,
        hybridEnv(classicalGe, hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = true))._1)
        else serializeStandaloneVerifier(compileV6(StatelessSlhDsaPureScript, pureEnv(primaryKp.pkBytes, mainnet = true))._1)''')
source = source.replace('        val res = Try(verifier.verify', '''        import sigmastate.interpreter.{CErgoTreeEvaluator, CostAccumulator}
        val ByteArrayConstant(payload) = exts(i).values(7.toByte)
        val raw = payload.toArray
        require(raw.sameElements(expected))
        val guard = SlhStubModel.checked(inputs(i).ergoTree, inputs(i).propositionBytes, raw)
        require(guard.source.getBytes(StandardCharsets.UTF_8).sameElements(SlhStubModel.generate()))
        val kernel = new SlhIndexModel.Kernel(raw)
        require(kernel.definitions == template.definitions && kernel.verifier.source == template.verifier.source)
        require(kernel.policy.shared == template.policy.shared && kernel.policy.choice == template.policy.choice)
        val runtime = new CErgoTreeEvaluator(ctx.withErgoTreeVersion(3).toSigmaContext(), Seq.empty,
          new CostAccumulator(JitCost(0), None), CErgoTreeEvaluator.DefaultProfiler, CErgoTreeEvaluator.DefaultEvalSettings)
        val direct = kernel.policy.evaluate(runtime)
        val reduced = sigma.data.CSigmaProp(verifier.fullReduction(inputs(i).ergoTree, ctx).value)
        require(direct == reduced)
        val mode = exts(i).values(0.toByte).value.asInstanceOf[Byte]
        def field(slot: Byte): Option[Array[Byte]] = exts(i).values.get(slot).map { value =>
          val ByteArrayConstant(data) = value
          data.toArray
        }
        val sample = SlhPolicyCases.Sample(height, inputs.toVector, dataInputs.toVector, outputs.toVector,
          i, Some(mode), field(1), field(2))
        val primary = if (hybrid) hybridPrimaryKp.pkBytes else primaryKp.pkBytes
        val code = if (direct == sigma.data.CSigmaProp(true)) "1" else {
          require(direct == sigma.data.CSigmaProp.withProveDlog(classicalGe))
          "3"
        }
        val row = Seq(sample.fields(full = true), label, Base16.encode(primary), Base16.encode(hybridEscapeColdPkHash),
          Base16.encode(classicalGe.getEncoded.toArray), Base16.encode(raw), Base16.encode(Blake2b256.hash(raw)), code)
        java.nio.file.Files.write(java.nio.file.Paths.get("views.tsv"),
          (row.mkString("\\t") + "\\n").getBytes(StandardCharsets.UTF_8), java.nio.file.StandardOpenOption.CREATE,
          java.nio.file.StandardOpenOption.APPEND)
        println("MATCH " + label + " " + i + " " + kernel.hash)
        val res = Try(verifier.verify''')
pure_start = find_index('test("2. StatelessSlhDsaPureVault')
hyb_start = find_index('test("3. StatelessSlhDsaHybridVault')
source += '  def main(args: Array[String]): Unit = { pureCases(); hybridCases() }\n'
source += '  def pureCases(): Unit = {\n' + extract_between('val (stubTree, _, ast, _) = buildPureStubVault(primaryKp.pkBytes, mainnet = true)', 'val sig1    = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, dig1)', pure_start)
source += '    select("pure", ast)\n' + extract_between('// Positive: stub spend (0 B Schnorr)', 'val (okStub, costStub, _) = verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extPure(sig1, ast)))', pure_start)
source += '    select("pureBatch", ast)\n' + extract_between('// Positive: 10-UTXO batch consolidation', 'val (okB10, costB10, _) = verifyTx(H, b10Ins, Vector.empty, b10Outs, b10Exts)', pure_start)
source += '    select("pureRenew", ast)\n' + extract_between('val old3yr   = makeBox', 'assert(verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, feeOut), Vector(extRef(ast)))._1)', pure_start) + '  }\n'
source += '  def hybridCases(): Unit = {\n' + extract_between('val (stubTree, _, ast, _) = buildHybridStubVault(classicalGe', 'val outs = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)', hyb_start)
source += '    select("dual", ast)\n' + extract_between('val d0 = computeTxDigest(HybridDomainMainnet, 0.toByte, boxA', 'assert(verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extHyb(s0, ast)), Map(0 -> classicalKey))._1)', hyb_start)
source += '    select("escape", ast)\n' + extract_between('val d1 = computeTxDigest(HybridDomainMainnet, 1.toByte, boxA', 'val (okEsc, _, baseTxId) = verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extEsc(s1, hybridEscapeColdKp.pkBytes, ast)), Map.empty)', hyb_start)
source += '    select("hybridBatch", ast)\n' + extract_between('val hBatchIns = (0 until 5)', 'assert(verifyTx(H, hBatchIns, Vector.empty, bOuts, bExts)._1)', hyb_start)
source += '    select("hybridRenew", ast)\n' + extract_between('val hybVlqOld   = makeBox', 'val hybRefOk    = new ErgoBoxCandidate', hyb_start) + extract_line('assert(verifyTx(H, Vector(hybVlqOld), Vector.empty, Vector(hybRefOk, feeOut), Vector(extRef(ast)))._1)', hyb_start) + '  }\n}\n'

if len(argv) >= 2 and argv[0] == '--check-export':
    if dry_run_export is not None:
        dry_run_export.write_text(source, encoding='utf8')
    print(f'SLH_REPLAY_EXPORT_CHECK=PASS (specSha256={SPEC_SHA256[:12]} lines={len(source.splitlines())})')
    sys.exit(0)

checked(jar, 'e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346',  # ergo-6.0.8.jar
        'bbc0ae76dcf0fee192cdf26daf437ba6c6f9eb1054fee657955c20beb2a4fbe6')  # ergo-6.0.9.jar
params = checked(epoch, '4a8f43c26e8d2aade4b22ca3625032a8f1199ab7e92793d38b0970c486753a53')
work.mkdir(exist_ok=False)
(work / 'wire').mkdir()
(work / 'epoch-extension.txt').write_bytes(params)
exporter = work / 'VaultExport.scala'
exporter.write_text(source, encoding='utf8')

observed = []

def run(version, src, classpath, main):
    compiler = os.pathsep.join(str(cache / module / version / f'{module}-{version}.jar') for module in ('scala-compiler','scala-library','scala-reflect'))
    classes = work / version
    classes.mkdir()
    def java(paths, *args):
        subprocess.run(['java','-Xmx2g','-cp',paths,*args], cwd=work, check=True)
    java(compiler, 'scala.tools.nsc.Main', '-encoding','UTF-8','-classpath',classpath,'-d',classes,src)
    result = subprocess.run(['java','-Xmx2g','-cp',str(classes) + os.pathsep + classpath,main],
                            cwd=work, stdout=subprocess.PIPE, check=True)
    observed.extend(line for line in result.stdout.decode('utf8').splitlines() if line.startswith(('MATCH ', 'PASS\t')))

classpath = (project / 'target/streams/test/fullClasspath/_global/streams/export').read_text().strip()
entries = [Path(entry) for entry in classpath.split(os.pathsep)]
if [entry.resolve() for entry in entries if entry.suffix != '.jar'] != [project / 'target/scala-2.13' / name for name in ('test-classes','classes')]:
    raise ValueError('unexpected class directories')
libraries = [entry for entry in entries if entry.suffix == '.jar']
libraries.extend(cache / module / version / f'{module}-{version}.jar' for version in ('2.13.16','2.12.20') for module in ('scala-compiler','scala-library','scala-reflect'))
if [f'{sha256(entry.read_bytes()).hexdigest()} {entry.name}' for entry in libraries] != (root / 'dependencies.txt').read_text().splitlines():
    raise ValueError('unexpected Scala dependencies')
run('2.13.16', exporter, classpath, 'ergo.quantum.VaultExport')
run('2.12.20', root / 'NodeCheck.scala', str(jar), 'NodeCheck')
for path in sorted((work / 'wire').iterdir()):
    observed.append(f'{sha256(path.read_bytes()).hexdigest()} {path.name}')
if observed != (root / 'expected.txt').read_text().splitlines():
    raise ValueError('unexpected JVM, node validation or wire result')
print('\n'.join(observed), flush=True)
formal = project / 'formal'
policy = checked(formal / 'PolicyReplay.lean', 'a420d01401a108bf13a0d63f5825aabecf7889ba2cbde2ab10dc9b12453d7f2a').decode()
program = work / 'WireReplay.lean'
program.write_text(policy.split('def main (args')[0] + (root / 'WireCheck.lean').read_text(encoding='utf8'), encoding='utf8')
subprocess.run(['lake','env','lean','--run',program, work / 'views.tsv'], cwd=formal, check=True)
