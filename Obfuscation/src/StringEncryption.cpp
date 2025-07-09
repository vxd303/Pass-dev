#include "StringEncryption.h"

#define DEBUG_TYPE "strenc"

using namespace llvm;

// Forward declaration
string genHashedName(GlobalVariable *GV);

// #define DEBUG_PRINT
#ifdef DEBUG_PRINT
// 如果开启调试打印，使用 llvm::errs() 输出调试信息
// 黄色打印
#define debugPrint(msg)                                                        \
  do {                                                                         \
                                                                               \
    outs() << "\033[1;33m[VMFlattening:" << __LINE__ << "] " << msg            \
           << "\033[0m\n";                                                     \
                                                                               \
  } while (0);
#else
// 关闭调试模式时，使用 do-while(0) 包装并消费参数
#define debugPrint(msg)                                                        \
  do {                                                                         \
    (void)(msg);                                                               \
  } while (0)
#endif



static cl::opt<int>
    ObfuTimes("mmgle-times", cl::init(1),
              cl::desc("Run GlobalsEncryption pass <gle-times> time(s)"));
static cl::opt<bool> OnlyStr("mmonlystr", cl::init(true),
                             cl::desc("Encrypt string variable only"));

PreservedAnalyses StringEncryptionPass::run(Module &M,
                                            ModuleAnalysisManager &AM) {
  bool isToObfuscate = false;
  for (Function &F : M) {
    if (toObfuscate(flag, &F, "strenc")) {
      isToObfuscate = true;
      break;
    }
  }

  if (!isToObfuscate) {
    return PreservedAnalyses::all();
  }

  INIT_CONTEXT(M);
  vector<GlobalVariable *> GVs;
  for (GlobalVariable &GV : M.globals()) {
    GVs.push_back(&GV);
  }

  for (int i = 0; i < ObfuTimes; i++) {
    for (GlobalVariable *GV : GVs) {
      // Only encrypt globals of integer and array
      if (!GV->getValueType()->isIntegerTy() &&
          !GV->getValueType()->isArrayTy()) {
        continue;
      }
      if (GV->hasInitializer() && GV->getInitializer() &&
          (GV->getName().contains(".str") || !OnlyStr) &&
          GV->getSection() != "llvm.metadata" // Error 2 Fix
          && GV->getSection().find(StringRef("__objc")) == string::npos &&
          GV->getName().find("OBJC") == string::npos) {
        
        // Check if already processed to avoid re-encryption
        if (M.getFunction(genHashedName(GV))) {
            continue;
        }

        Constant *initializer = GV->getInitializer();
        if (ConstantDataArray *arrData =
                dyn_cast<ConstantDataArray>(initializer)) {
          uint32_t eleSize = arrData->getElementByteSize();
          uint32_t eleNum = arrData->getNumElements();
          uint32_t arrLen = eleNum * eleSize;
          char *data =
              const_cast<char *>(arrData->getRawDataValues().data());
          char *dataCopy = new char[arrLen];
          memcpy(dataCopy, data, arrLen);
          uint64_t key = cryptoutils->get_uint64_t();
          // A simple xor encryption
          for (uint32_t j = 0; j < arrLen; j++) {
            dataCopy[j] ^= ((char *)&key)[j % eleSize];
          }
          GV->setInitializer(
              ConstantDataArray::getRaw(StringRef(dataCopy, arrLen), eleNum,
                                        arrData->getElementType()));
          GV->setConstant(false);
          insertArrayDecryption(M, {GV, key, eleNum});
          delete[] dataCopy; // Fix memory leak
        } else if (ConstantInt *intData = dyn_cast<ConstantInt>(initializer)) {
          uint64_t key = cryptoutils->get_uint64_t();
          // Error 3 Fix
          ConstantInt *enc = cast<ConstantInt>(
              CONST(intData->getType(), key ^ intData->getZExtValue()));
          GV->setInitializer(enc);
          GV->setConstant(false);
          insertIntDecryption(M, {GV, key, 1LL});
        }
      }
    }
  }
  return PreservedAnalyses::all();
}
/*
    Generate a hashed name for the decryption function of a global variable to
    be encrypted
    e.g. 44b5bc44f8b7f2d95383c20f3ee762c9beee8913
*/
string genHashedName(GlobalVariable *GV) {
  Module &M = *GV->getParent();
  string funcName =
      formatv("{0}_{1:x-}", M.getName(), M.getMDKindID(GV->getName()));
  SHA1 sha1;
  sha1.init();
  sha1.update(ArrayRef<uint8_t>(
      reinterpret_cast<const uint8_t *>(funcName.data()),
      funcName.size()));         // SHA1 update takes ArrayRef<uint8_t>
  auto hashArray = sha1.final(); // Returns std::array<uint8_t, 20>
  // Error 4 Fix
  StringRef digest(reinterpret_cast<const char *>(hashArray.data()),
                   hashArray.size());
  std::stringstream ss;
  ss << std::hex;
  for (size_t i = 0; i < digest.size(); i++) {
    ss << std::setw(2) << std::setfill('0')
       << (unsigned)(static_cast<uint8_t>(
              digest[i])); // Ensure correct unsigned char interpretation
  }
  return ss.str();
}

void StringEncryptionPass::insertIntDecryption(Module &M, EncryptedGV encGV) {
  vector<Type *> args;
  FunctionType *funcType =
      FunctionType::get(Type::getVoidTy(M.getContext()), args, false);
  string funcName = genHashedName(encGV.GV);
  FunctionCallee callee = M.getOrInsertFunction(funcName, funcType);
  Function *func = cast<Function>(callee.getCallee());

  BasicBlock *entry = BasicBlock::Create(*CONTEXT, "entry", func);
  IRBuilder<> builder(*CONTEXT);
  builder.SetInsertPoint(entry);
  LoadInst *val = builder.CreateLoad(encGV.GV->getValueType(), encGV.GV, "");
  Value *xorVal =
      builder.CreateXor(val, CONST(encGV.GV->getValueType(), encGV.key));
  builder.CreateStore(xorVal, encGV.GV);
  builder.CreateRetVoid();
  appendToGlobalCtors(M, func, 0);
}

void StringEncryptionPass::insertArrayDecryption(Module &M, EncryptedGV encGV) {
  vector<Type *> args;
  FunctionType *funcType =
      FunctionType::get(Type::getVoidTy(M.getContext()), args, false);
  string funcName = genHashedName(encGV.GV);
  FunctionCallee callee = M.getOrInsertFunction(funcName, funcType);
  Function *func = cast<Function>(callee.getCallee());

  BasicBlock *entry = BasicBlock::Create(*CONTEXT, "entry", func);
  BasicBlock *forCond = BasicBlock::Create(*CONTEXT, "for.cond", func);
  BasicBlock *forBody = BasicBlock::Create(*CONTEXT, "for.body", func);
  BasicBlock *forInc = BasicBlock::Create(*CONTEXT, "for.inc", func);
  BasicBlock *forEnd = BasicBlock::Create(*CONTEXT, "for.inc", func);

  IRBuilder<> builder(*CONTEXT);
  builder.SetInsertPoint(entry);
  AllocaInst *indexPtr = builder.CreateAlloca(TYPE_I32, CONST_I32(1), "i");
  builder.CreateStore(CONST_I32(0), indexPtr);
  builder.CreateBr(forCond);
  builder.SetInsertPoint(forCond);
  LoadInst *index = builder.CreateLoad(TYPE_I32, indexPtr);
  ICmpInst *cond =
      cast<ICmpInst>(builder.CreateICmpSLT(index, CONST_I32(encGV.len)));
  builder.CreateCondBr(cond, forBody, forEnd);
  builder.SetInsertPoint(forBody);
    Value *indexList[2] = {CONST_I32(0), index};
    // Error 6 Fix (GEP)
    Value *ele = builder.CreateGEP(encGV.GV->getValueType(), encGV.GV, ArrayRef<Value *>(indexList, 2));
    ArrayType *arrTy = cast<ArrayType>(encGV.GV->getValueType());
    Type *eleTy = arrTy->getElementType();
    // Error 6 Fix (Load)
    Value *encEle =
        builder.CreateXor(builder.CreateLoad(eleTy, ele), CONST(eleTy, encGV.key));
  builder.CreateStore(encEle, ele);
  builder.CreateBr(forInc);
  builder.SetInsertPoint(forInc);
  builder.CreateStore(builder.CreateAdd(index, CONST_I32(1)), indexPtr);
  builder.CreateBr(forCond);

  builder.SetInsertPoint(forEnd);
  builder.CreateRetVoid();
  appendToGlobalCtors(M, func, 0);
}

StringEncryptionPass *llvm::createStringEncryption(bool flag) {
  return new StringEncryptionPass(flag);
}