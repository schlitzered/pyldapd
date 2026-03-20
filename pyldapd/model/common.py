import re
from typing import Literal
from typing import List
from typing import Optional
from typing_extensions import Annotated
from pydantic import BaseModel
from pydantic.functional_validators import AfterValidator

sort_order_literal = Literal["ascending", "descending"]

filter_complex_search_pattern = re.compile(
    r"^([a-zA-Z0-9_\-\.]+)\:(eq|ne|gt|gte|lt|lte|in|nin|regex)\:(str|int|float|bool)\:(.*)$"
)

def validate_filter_complex_search(v: List[str] | None) -> List[str] | None:
    if v is None:
        return v
    for item in v:
        if not filter_complex_search_pattern.match(item):
            raise ValueError(
                f"Invalid filter complex search format: {item}. "
                "Expected format: attribute:operator:type:value"
            )
    return v

filter_complex_search = Annotated[
    Optional[List[str]], AfterValidator(validate_filter_complex_search)
]

class MetaMulti(BaseModel):
    result_size: Optional[int] = None

class DataDelete(BaseModel):
    status: str = "deleted"