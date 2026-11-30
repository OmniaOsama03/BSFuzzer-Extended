import os
import json
from typing import Literal, Dict, Any
from langchain_openai import ChatOpenAI






# BSFuzzer-Extended: environment variable <- key name in the key file ("llm_key" section)
KEY_FILE_ENTRIES = {
    "DEEP_SEEK_API_KEY": "deepseek_api_key",
    "OPENAI_API_KEY": "gpt_api_key",
    "XAI_API_KEY": "grok_api_key",
    "HW_API_KEY": "hw_api_key",
    "NIVIDA_API_KEY": "nivida_api_key",
    "ALI_DEEPSEEK_API_KEY": "ali_deepseek_api_key",
    "GOOGLE_API_KEY": "google_api_key",
    "ZETA_API_KEY": "zeta_api_key",
}
DEFAULT_KEY_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "config", "model_key.json")


def load_key_file(path=None):
    """Copy API keys from the key file into the environment.

    BSFuzzer-Extended: the file location is $BSFUZZ_KEY_FILE (default config/model_key.json)
    instead of a hardcoded home directory. A missing file is fine (keys may already be in the
    environment, e.g. OPENAI_API_KEY); empty or missing entries are skipped (the original
    code assigned None, which raises); variables that are already set are never overwritten.
    """
    path = path or os.environ.get("BSFUZZ_KEY_FILE") or DEFAULT_KEY_FILE
    if not os.path.exists(path):
        return
    with open(path, "r") as file:
        keys = json.load(file).get("llm_key", {})
    for env_name, key_name in KEY_FILE_ENTRIES.items():
        value = keys.get(key_name)
        if value and not os.environ.get(env_name):
            os.environ[env_name] = value


class ModelConfig:
    """
    配置不同AI模型的参数
    """
    def __init__(self, model_provider):
        self.model_provider = model_provider

        load_key_file()
        self.config = self._get_model_config()
        self.llm = self._initialize_llm()

    
    def _get_model_config(self):
        if self.model_provider == "openai":
            return {
                "api_key": os.getenv("OPENAI_API_KEY"),
                # 默认使用兼容 Chat Completions 的模型，避免 Responses-only 模型导致 stop 参数报错
                "model": "gpt-4o-mini-2024-07-18",
                "temperature": 1,
                "max_tokens": 2048,
            }
        elif self.model_provider == "grok":
            return {
                "api_key": os.getenv("XAI_API_KEY"),
                "model": "grok-3",
                "temperature": 0.7,
                "max_tokens": 4096,
            }
        elif self.model_provider == "deepseek":
            return {
                "api_key": os.getenv("DEEP_SEEK_API_KEY"),
                "model": "deepseek-reasoner",
                "temperature": 0.7,
                "max_tokens": 4096,
            }
        elif self.model_provider == "hw":
            return {
                "api_key": os.getenv("HW_API_KEY"),
                "model": "DeepSeek-R1",
                "temperature": 0.7,
                "max_tokens": 4096,
            }
        elif self.model_provider == "nivida":
            return {
                "api_key": os.getenv("NIVIDA_API_KEY"),
                "model": "deepseek-ai/deepseek-r1",
                "temperature": 0.7,
                "max_tokens": 4096,
            }
        elif self.model_provider == "ali":
            return {
                "api_key": os.getenv("ALI_DEEPSEEK_API_KEY"),
                "model": "qwq-32b",
                "temperature": 0.7,
                "max_tokens": 4096,
            }
        elif self.model_provider == "google":
            return {
                "api_key": os.getenv("GOOGLE_API_KEY"),
                "model": "gemini-2.5-pro-preview-03-25",
                "temperature": 0.7,
                "max_tokens": 4096,
            }
        elif self.model_provider == "Zeta":
            return {
                "api_key": os.getenv("ZETA_API_KEY"),
                "model": "o1-high",
                "temperature": 0.7,
                "max_tokens": 4096,
            }
        
        else:
            raise ValueError("Unsupported model provider")
    
    def _initialize_llm(self):
        if self.model_provider == "openai":
            return ChatOpenAI(model_name=self.config["model"], temperature=self.config["temperature"], )
        elif self.model_provider == "grok":
            return ChatOpenAI(api_key=self.config["api_key"],model_name=self.config["model"], temperature=self.config["temperature"],base_url="https://api.x.ai/v1")
        elif self.model_provider == "deepseek":
            return ChatOpenAI(api_key=self.config["api_key"],model_name=self.config["model"], temperature=self.config["temperature"],base_url="https://api.deepseek.com/v1")
        elif self.model_provider == "hw":
            return ChatOpenAI(api_key=self.config["api_key"],model_name=self.config["model"], temperature=self.config["temperature"],base_url="https://maas-cn-southwest-2.modelarts-maas.com/v1/infers/952e4f88-ef93-4398-ae8d-af37f63f0d8e/v1")
        elif self.model_provider == "nivida":
            return ChatOpenAI(api_key=self.config["api_key"],model_name=self.config["model"], temperature=self.config["temperature"],base_url="https://integrate.api.nvidia.com/v1")
        elif self.model_provider == "ali":
            return ChatOpenAI(api_key=self.config["api_key"],model_name=self.config["model"], temperature=self.config["temperature"],base_url="https://dashscope.aliyuncs.com/compatible-mode/v1/",streaming=True)
        elif self.model_provider == "google":
            client = ChatOpenAI(api_key=self.config["api_key"],model=self.config["model"], temperature=self.config["temperature"],base_url="https://generativelanguage.googleapis.com/v1beta/openai/")
            return client
        elif self.model_provider == "Zeta":
            return ChatOpenAI(api_key=self.config["api_key"],model_name=self.config["model"], temperature=self.config["temperature"],base_url="https://api.zetatechs.online/v1")
        else:
            raise ValueError("Unsupported model provider")
    
    def get_config(self) -> Dict[str, Any]:
        return self.config
    
    def get_llm(self):
        return self.llm
    
    def update_config(self, new_config: Dict[str, Any]):
        """
        更新配置参数
        """
        # 规范化模型名，避免使用不兼容 stop 参数的 Responses-only 模型
        normalized_config = dict(new_config)
        if self.model_provider == "openai":
            model_name = normalized_config.get("model") or self.config.get("model")
            if isinstance(model_name, str):
                lower_name = model_name.lower()
                # 将 gpt-5* 或 o*（常见 Responses-only）模型降级到兼容 Chat Completions 的模型
                if lower_name.startswith("gpt-5") or lower_name.startswith("o1") or lower_name.startswith("o3") or lower_name.startswith("o4"):
                    normalized_config["model"] = "gpt-4o-mini-2024-07-18"
        self.config.update(normalized_config)
        self.llm = self._initialize_llm()

# 示例用法
if __name__ == "__main__":

#     # config = ModelConfig(model_provider="google")
#     # llm = config.get_llm()
#     # result = llm.models.generate_content(model="gemini-2.0-flash",contents="hello")   
#     # print(result.text)

    config = ModelConfig(model_provider="google")
    llm = config.get_llm()
    # print(llm.model_name)
    result = llm.invoke("请问你是那个模型")
    print(result.content)
    # google
    # config = ModelConfig(model_provider="google")
    # llm = config.get_llm()

    # result = llm.invoke("hello")
    # print(result.content)


   
