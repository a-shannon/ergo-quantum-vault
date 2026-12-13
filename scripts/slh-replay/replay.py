from pathlib import Path
from hashlib import sha256
import os
import subprocess
import sys

root = Path(__file__).resolve().parent
project, jar, epoch, cache, work = map(lambda value: Path(value).resolve(), sys.argv[1:])
spec = project / 'src/test/scala/ergo/quantum/StatelessSlhDsaVaultSpec.scala'

def checked(path, expected):
    data = path.read_bytes()
    if sha256(data).hexdigest() != expected:
        raise ValueError(path)
    return data

checked(jar, 'e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346')
params = checked(epoch, '4a8f43c26e8d2aade4b22ca3625032a8f1199ab7e92793d38b0970c486753a53')
lines = checked(spec, 'e8880e3c3efd3b05b844d407f7c71df73e6a228ff74b2029740f74d6da36531d').decode().splitlines()
work.mkdir(exist_ok=False)
(work / 'wire').mkdir()
(work / 'epoch-extension.txt').write_bytes(params)

def extract(first, last):
    return '\n'.join(lines[first-1:last]) + '\n'

source = extract(1,187).replace('class StatelessSlhDsaVaultSpec extends AnyFunSuite {', '''object VaultExport {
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
source += '  def main(args: Array[String]): Unit = { pureCases(); hybridCases() }\n'
source += '  def pureCases(): Unit = {\n' + extract(275,285)
source += '    select("pure", ast)\n' + extract(287,288)
source += '    select("pureBatch", ast)\n' + extract(299,305)
source += '    select("pureRenew", ast)\n' + extract(353,356) + '  }\n'
source += '  def hybridCases(): Unit = {\n' + extract(410,414)
source += '    select("dual", ast)\n' + extract(416,418)
source += '    select("escape", ast)\n' + extract(427,430)
source += '    select("hybridBatch", ast)\n' + extract(452,457)
source += '    select("hybridRenew", ast)\n' + extract(467,468) + extract(473,473) + '  }\n}\n'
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
